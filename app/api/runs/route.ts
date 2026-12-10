import { NextResponse } from "next/server";
import { listRuns, newRunId, type RunMode } from "@/lib/runs";
import { liveReadiness, startRun } from "@/lib/sandbox";

export const maxDuration = 60;
const LIVE_CONFIRMATION = "RUN LIVE ON STAGING";

export async function GET() {
  return NextResponse.json({ runs: await listRuns() });
}

export async function POST(request: Request) {
  const body = (await request.json().catch(() => ({}))) as { mode?: string; confirm?: string };
  const mode: RunMode = body.mode === "live" ? "live" : body.mode === "connectivity" ? "connectivity" : "dry-run";

  // Both modes send real traffic to staging, so both need the ROE settings and the typed confirmation.
  if (mode === "live" || mode === "connectivity") {
    const problems = liveReadiness(mode);
    if (problems.length) return NextResponse.json({ error: "Live run refused", problems }, { status: 400 });
    if (body.confirm !== LIVE_CONFIRMATION) {
      return NextResponse.json({ error: `Type "${LIVE_CONFIRMATION}" to confirm a live run` }, { status: 400 });
    }
  }

  // One run at a time, so the 100-request cap per run is also the most the staging environment sees at once.
  const running = (await listRuns(10)).find((r) => r.status === "running");
  if (running) {
    return NextResponse.json({ error: `Run ${running.id} is still running` }, { status: 409 });
  }

  try {
    const meta = await startRun(newRunId(), mode);
    return NextResponse.json({ run: meta }, { status: 201 });
  } catch (err) {
    return NextResponse.json({ error: (err as Error).message }, { status: 500 });
  }
}
