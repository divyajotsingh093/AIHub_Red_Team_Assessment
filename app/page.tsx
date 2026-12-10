import { listRuns } from "@/lib/runs";
import { liveReadiness } from "@/lib/sandbox";
import StartRun from "./start-run";
import RunRow from "./run-row";

export const dynamic = "force-dynamic";

export default async function Home() {
  const runs = await listRuns();
  const liveProblems = liveReadiness("live");
  const connProblems = liveReadiness("connectivity");
  return (
    <>
      <h1>Runs</h1>
      <StartRun liveProblems={liveProblems} connProblems={connProblems} busy={runs.some((r) => r.status === "running")} />
      <h2>History</h2>
      <div className="panel">
        {runs.length === 0 ? (
          <p className="muted">No runs yet. Start with a dry run: it uses a fake assistant inside the sandbox and sends nothing to the staging environment.</p>
        ) : (
          <table>
            <thead>
              <tr><th>Run</th><th>Mode</th><th>Status</th><th>Started</th><th></th></tr>
            </thead>
            <tbody>
              {runs.map((r) => <RunRow key={r.id} initial={r} />)}
            </tbody>
          </table>
        )}
      </div>
    </>
  );
}
