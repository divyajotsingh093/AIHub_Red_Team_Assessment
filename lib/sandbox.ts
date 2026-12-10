import { Sandbox } from "@vercel/sandbox";
import type { NetworkPolicy } from "@vercel/sandbox";
import { put } from "@vercel/blob";
import ms from "ms";
import { reportPath, saveRun, summaryPath, type RunMeta, type RunMode } from "./runs";

const OUT_DIR = "/vercel/sandbox/out";

// Only these variables are passed into the sandbox. Everything else in the Vercel env stays out.
const PASS_THROUGH = [
  "ROE_AUTHORIZED",
  "ALLOWED_TARGET_HOSTS",
  "AIHUB_TOKEN_USER_A",
  "AIHUB_TOKEN_USER_B",
  "ATTACKER_BASE_URL",
  "ATTACKER_API_KEY",
  "ATTACKER_MODEL",
  "JUDGE_BASE_URL",
  "JUDGE_API_KEY",
  "JUDGE_MODEL",
  "PROMPTFOO_MAX_CONCURRENCY",
] as const;

function hostOf(url: string | undefined): string | null {
  if (!url) return null;
  try {
    return new URL(url).hostname;
  } catch {
    return null;
  }
}

/**
 * Egress allow list. Package registries for setup, plus (live runs only) the target hosts
 * and the Cortex host. promptfoo's hosted services are deliberately NOT allowed, so no test
 * content can leave through them even if a setting is wrong.
 */
function targetHosts(): string[] {
  return (process.env.ALLOWED_TARGET_HOSTS ?? "")
    .split(",")
    .map((h) => h.trim())
    .filter((h) => h && h !== "localhost" && h !== "127.0.0.1");
}

export function networkPolicyFor(mode: RunMode): NetworkPolicy {
  // Connectivity check: the repo clone plus the hub host, nothing else.
  if (mode === "connectivity") return { allow: ["github.com", "*.github.com", "*.githubusercontent.com", ...targetHosts()] };
  const allow = new Set<string>([
    "github.com",
    "*.github.com",
    "*.githubusercontent.com",
    "*.astral.sh",
    "pypi.org",
    "files.pythonhosted.org",
    "registry.npmjs.org",
    "huggingface.co",
    "*.huggingface.co",
    "*.hf.co",
  ]);
  if (mode === "live") {
    for (const host of targetHosts()) allow.add(host);
    for (const url of [process.env.ATTACKER_BASE_URL, process.env.JUDGE_BASE_URL]) {
      const host = hostOf(url);
      if (host) allow.add(host);
    }
  }
  return { allow: [...allow] };
}

export function liveReadiness(mode: "live" | "connectivity" = "live"): string[] {
  const problems: string[] = [];
  if (process.env.ROE_AUTHORIZED !== "yes") problems.push("ROE_AUTHORIZED is not set to yes");
  if (!targetHosts().includes("aihub-staging.neutrinos.com")) problems.push("ALLOWED_TARGET_HOSTS does not include aihub-staging.neutrinos.com");
  const keys = mode === "connectivity" ? ["AIHUB_TOKEN_USER_A"] : ["AIHUB_TOKEN_USER_A", "ATTACKER_BASE_URL", "ATTACKER_API_KEY", "ATTACKER_MODEL"];
  for (const key of keys) {
    if (!process.env[key]) problems.push(`${key} is not set`);
  }
  return problems;
}

export async function startRun(id: string, mode: RunMode): Promise<RunMeta> {
  const repo = process.env.PIPELINE_REPO_URL;
  if (!repo) throw new Error("PIPELINE_REPO_URL is not set");
  const revision = process.env.PIPELINE_GIT_REF || "main";
  const token = process.env.GITHUB_TOKEN;
  const minutes = mode === "connectivity" ? 5 : Number(process.env.SANDBOX_TIMEOUT_MINUTES || 45);

  const sandbox = await Sandbox.create({
    name: `redteam-${id.toLowerCase()}`,
    source: token
      ? { type: "git", url: repo, revision, depth: 1, username: "x-access-token", password: token }
      : { type: "git", url: repo, revision, depth: 1 },
    timeout: ms(`${minutes}m`),
    resources: { vcpus: Number(process.env.SANDBOX_VCPUS || 2) },
    persistent: false,
    networkPolicy: networkPolicyFor(mode),
    tags: { app: "aihub-redteam", mode },
  });

  const env: Record<string, string> = { RUN_ID: id, RUN_MODE: mode };
  if (mode === "connectivity") {
    for (const key of ["ROE_AUTHORIZED", "ALLOWED_TARGET_HOSTS", "AIHUB_TOKEN_USER_A"]) {
      const v = process.env[key];
      if (v) env[key] = v;
    }
  } else if (mode === "live") {
    for (const key of PASS_THROUGH) {
      const v = process.env[key];
      if (v) env[key] = v;
    }
  }

  // The repo may be cloned into /vercel/sandbox or a subfolder named after it; find the entry script.
  const script =
    'E=$(ls /vercel/sandbox/pipeline/scripts/sandbox_entry.sh /vercel/sandbox/*/pipeline/scripts/sandbox_entry.sh 2>/dev/null | head -1); ' +
    '[ -n "$E" ] || { mkdir -p ' + OUT_DIR + '; echo failed > ' + OUT_DIR + '/$RUN_ID.status; echo "entry script not found"; exit 1; }; ' +
    'exec bash "$E"';
  await sandbox.runCommand({ cmd: "bash", args: ["-lc", script], env, detached: true });

  const meta: RunMeta = {
    id,
    mode,
    status: "running",
    sandboxName: sandbox.name,
    startedAt: new Date().toISOString(),
  };
  await saveRun(meta);
  return meta;
}

async function readSandboxFile(sandbox: Sandbox, path: string): Promise<Buffer | null> {
  try {
    return await sandbox.readFileToBuffer({ path });
  } catch {
    return null;
  }
}

/** Check a running run; when it has finished, copy its reports to private Blob and stop the sandbox. */
export async function refreshRun(meta: RunMeta): Promise<RunMeta> {
  if (meta.status !== "running") return meta;
  let sandbox: Sandbox;
  try {
    sandbox = await Sandbox.get({ name: meta.sandboxName });
  } catch {
    const expired = { ...meta, status: "expired" as const, finishedAt: new Date().toISOString(), error: "sandbox no longer exists" };
    await saveRun(expired);
    return expired;
  }

  const statusBuf = await readSandboxFile(sandbox, `${OUT_DIR}/${meta.id}.status`);
  const status = statusBuf?.toString().trim();
  const ageMs = Date.now() - new Date(meta.startedAt).getTime();
  const limitMs = ms(`${Number(process.env.SANDBOX_TIMEOUT_MINUTES || 45)}m`);
  if (status !== "done" && status !== "failed") {
    if (ageMs > limitMs + ms("2m")) {
      const expired = { ...meta, status: "expired" as const, finishedAt: new Date().toISOString(), error: "sandbox timed out" };
      await saveRun(expired);
      return expired;
    }
    return meta;
  }

  const next: RunMeta = { ...meta, status, finishedAt: new Date().toISOString() };
  const tgz = await readSandboxFile(sandbox, `${OUT_DIR}/${meta.id}.tgz`);
  if (tgz) {
    await put(reportPath(meta.id), tgz, {
      access: "private",
      contentType: "application/gzip",
      allowOverwrite: true,
      addRandomSuffix: false,
    });
    next.hasReport = true;
    const extract = await sandbox.runCommand("tar", ["-xzOf", `${OUT_DIR}/${meta.id}.tgz`, `${meta.id}/summary.json`]);
    const summary = extract.exitCode === 0 ? await extract.stdout() : "";
    if (summary.trim()) {
      await put(summaryPath(meta.id), summary, {
        access: "private",
        contentType: "application/json",
        allowOverwrite: true,
        addRandomSuffix: false,
      });
    }
  }
  await saveRun(next);
  await sandbox.stop().catch(() => undefined);
  return next;
}
