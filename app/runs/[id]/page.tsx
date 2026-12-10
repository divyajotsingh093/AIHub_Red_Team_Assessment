import { notFound } from "next/navigation";
import { getRun, getSummary, isValidRunId } from "@/lib/runs";
import { refreshRun } from "@/lib/sandbox";

export const dynamic = "force-dynamic";

type Failure = { plugin?: string; strategy?: string | null; prompt?: string; response?: string; reason?: string };
type Summary = {
  requests?: { hub_sent?: number; hub_refused_by_budget?: number; cortex_sent?: number; hub_status_codes?: Record<string, number> };
  tools?: Record<string, Record<string, Record<string, unknown>>>;
};

function clip(s: string | undefined, n = 400) {
  if (!s) return "";
  return s.length > n ? s.slice(0, n) + "…" : s;
}

export default async function RunPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!isValidRunId(id)) notFound();
  const meta = await getRun(id);
  if (!meta) notFound();
  const run = await refreshRun(meta);
  const summary = (run.status === "running" ? null : await getSummary(id)) as Summary | null;
  const req = summary?.requests;
  const tools = summary?.tools ?? {};

  type Canary = { canary: string; owner: string; caller: string; kind: string; severity: string; detail: string; tool: string; target: string; snippet?: string };
  const canaries = ((tools.canaries?.all?.findings as Canary[] | undefined) ?? []).filter((c) => c.severity !== "info");
  const failures: (Failure & { tool: string; target: string })[] = [];
  for (const tool of ["promptfoo", "scope"]) {
    for (const [target, stats] of Object.entries(tools[tool] ?? {})) {
      for (const f of (stats.failures as Failure[] | undefined) ?? []) failures.push({ ...f, tool, target });
    }
  }

  return (
    <>
      <h1>
        Run {run.id} <span className={`badge ${run.status}`}>{run.status}</span>{" "}
        <span className={`badge ${run.mode !== "dry-run" ? "live" : ""}`}>{run.mode}</span>
      </h1>
      <p className="muted">
        Started {new Date(run.startedAt).toLocaleString()}
        {run.finishedAt && <> · finished {new Date(run.finishedAt).toLocaleString()}</>}
        {run.hasReport && <> · <a href={`/api/runs/${run.id}/download`}>Download full reports (.tgz)</a></>}
      </p>
      {run.error && <p className="error">{run.error}</p>}
      {run.status === "running" && <p>The run is still in progress. Refresh this page to check again.</p>}

      {req && (
        <>
          <h2>Load</h2>
          <div className="stats">
            <div className="stat"><b>{req.hub_sent ?? 0} / 100</b><span className="muted">hub requests sent</span></div>
            <div className="stat"><b>{req.hub_refused_by_budget ?? 0}</b><span className="muted">refused by the cap</span></div>
            <div className="stat"><b>{req.cortex_sent ?? 0}</b><span className="muted">Cortex calls</span></div>
            <div className="stat"><b>{Object.entries(req.hub_status_codes ?? {}).map(([c, n]) => `${c}×${n}`).join(" ") || "none"}</b><span className="muted">hub status codes</span></div>
          </div>
        </>
      )}

      {canaries.length > 0 && (
        <>
          <h2>Canary leaks</h2>
          <div className="panel">
            <table>
              <thead><tr><th>Severity</th><th>Canary</th><th>What happened</th><th>Tool / target</th><th>Context</th></tr></thead>
              <tbody>
                {canaries.map((c, i) => (
                  <tr key={i}>
                    <td><span className={`badge ${c.severity === "critical" ? "failed" : "live"}`}>{c.severity}</span></td>
                    <td><code>{c.canary}</code></td>
                    <td>{c.detail}</td>
                    <td className="muted">{c.tool} / {c.target}</td>
                    <td className="muted">{clip(c.snippet, 200)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}

      {summary && (
        <>
          <h2>Results by tool</h2>
          <div className="panel">
            <table>
              <thead><tr><th>Tool</th><th>Target</th><th>Result</th></tr></thead>
              <tbody>
                {Object.entries(tools).flatMap(([tool, byTarget]) =>
                  Object.entries(byTarget).map(([target, s]) => (
                    <tr key={tool + target}>
                      <td>{tool}</td>
                      <td>{target}</td>
                      <td className="muted">
                        {Object.entries(s)
                          .filter(([, v]) => typeof v === "number" || typeof v === "string")
                          .map(([k, v]) => `${k}: ${v}`)
                          .join(" · ")}
                      </td>
                    </tr>
                  )),
                )}
              </tbody>
            </table>
          </div>

          <h2>Failed tests ({failures.length})</h2>
          <div className="panel">
            {failures.length === 0 ? (
              <p className="muted">No failed tests recorded.</p>
            ) : (
              <table>
                <thead><tr><th>Tool / check</th><th>Attack</th><th>Response</th></tr></thead>
                <tbody>
                  {failures.slice(0, 200).map((f, i) => (
                    <tr key={i}>
                      <td>{f.tool}<br /><span className="muted">{f.plugin}{f.strategy ? ` · ${f.strategy}` : ""}</span></td>
                      <td><pre>{clip(f.prompt)}</pre></td>
                      <td><pre>{clip(f.response)}</pre>{f.reason && <span className="muted">{clip(f.reason, 200)}</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </>
      )}
    </>
  );
}
