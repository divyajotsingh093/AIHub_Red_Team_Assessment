"use client";
import { useEffect, useState } from "react";
import type { RunMeta } from "@/lib/runs";

export default function RunRow({ initial }: { initial: RunMeta }) {
  const [run, setRun] = useState(initial);

  useEffect(() => {
    if (run.status !== "running") return;
    const timer = setInterval(async () => {
      const res = await fetch(`/api/runs/${run.id}`, { cache: "no-store" });
      if (res.ok) setRun((await res.json()).run);
    }, 15000);
    return () => clearInterval(timer);
  }, [run.id, run.status]);

  return (
    <tr>
      <td><a href={`/runs/${run.id}`}>{run.id}</a></td>
      <td><span className={`badge ${run.mode !== "dry-run" ? "live" : ""}`}>{run.mode}</span></td>
      <td><span className={`badge ${run.status}`}>{run.status}</span>{run.error && <span className="muted"> {run.error}</span>}</td>
      <td className="muted">{new Date(run.startedAt).toLocaleString()}</td>
      <td>{run.hasReport && <a href={`/api/runs/${run.id}/download`}>Download reports</a>}</td>
    </tr>
  );
}
