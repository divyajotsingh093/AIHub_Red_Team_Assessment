import { get } from "@vercel/blob";
import { isValidRunId, reportPath } from "@/lib/runs";

export async function GET(_request: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!isValidRunId(id)) return new Response("bad run id", { status: 400 });
  const res = await get(reportPath(id), { access: "private" });
  if (!res || !res.stream) return new Response("not found", { status: 404 });
  return new Response(res.stream, {
    headers: {
      "Content-Type": "application/gzip",
      "Content-Disposition": `attachment; filename="redteam-${id}.tgz"`,
      "Cache-Control": "private, no-store",
    },
  });
}
