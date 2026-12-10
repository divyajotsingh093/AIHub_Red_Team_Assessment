import { NextResponse } from "next/server";
import { getRun, getSummary, isValidRunId } from "@/lib/runs";
import { refreshRun } from "@/lib/sandbox";

export const maxDuration = 60;

export async function GET(_request: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!isValidRunId(id)) return NextResponse.json({ error: "bad run id" }, { status: 400 });
  const meta = await getRun(id);
  if (!meta) return NextResponse.json({ error: "not found" }, { status: 404 });
  const run = await refreshRun(meta);
  const summary = run.status === "running" ? null : await getSummary(id);
  return NextResponse.json({ run, summary });
}
