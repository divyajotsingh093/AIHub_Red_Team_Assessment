import { get, list, put } from "@vercel/blob";

export type RunMode = "dry-run" | "connectivity" | "live";
export type RunStatus = "running" | "done" | "failed" | "expired";

export interface RunMeta {
  id: string;
  mode: RunMode;
  status: RunStatus;
  sandboxName: string;
  startedAt: string;
  finishedAt?: string;
  error?: string;
  hasReport?: boolean;
}

// Everything lives in a PRIVATE Blob store under runs/<id>/.
const metaPath = (id: string) => `runs/${id}/meta.json`;
export const summaryPath = (id: string) => `runs/${id}/summary.json`;
export const reportPath = (id: string) => `runs/${id}/reports.tgz`;

export function newRunId(): string {
  return new Date().toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
}

export function isValidRunId(id: string): boolean {
  return /^\d{8}T\d{6}Z$/.test(id);
}

export async function saveRun(meta: RunMeta): Promise<void> {
  await put(metaPath(meta.id), JSON.stringify(meta, null, 2), {
    access: "private",
    contentType: "application/json",
    allowOverwrite: true,
    addRandomSuffix: false,
  });
}

async function readText(pathname: string): Promise<string | null> {
  const res = await get(pathname, { access: "private", useCache: false });
  if (!res || !res.stream) return null;
  return await new Response(res.stream).text();
}

export async function getRun(id: string): Promise<RunMeta | null> {
  const text = await readText(metaPath(id));
  return text ? (JSON.parse(text) as RunMeta) : null;
}

export async function getSummary(id: string): Promise<unknown | null> {
  const text = await readText(summaryPath(id));
  return text ? JSON.parse(text) : null;
}

export async function listRuns(limit = 50): Promise<RunMeta[]> {
  const ids = new Set<string>();
  let cursor: string | undefined;
  do {
    const page = await list({ prefix: "runs/", cursor, limit: 1000 });
    for (const b of page.blobs) {
      const m = b.pathname.match(/^runs\/([^/]+)\/meta\.json$/);
      if (m) ids.add(m[1]);
    }
    cursor = page.hasMore ? page.cursor : undefined;
  } while (cursor);
  const sorted = [...ids].sort().reverse().slice(0, limit);
  const metas = await Promise.all(sorted.map(getRun));
  return metas.filter((m): m is RunMeta => m !== null);
}
