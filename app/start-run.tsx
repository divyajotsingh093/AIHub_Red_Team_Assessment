"use client";
import { useState } from "react";
import { useRouter } from "next/navigation";

const CONFIRM = "RUN LIVE ON STAGING";

export default function StartRun({ liveProblems, busy }: { liveProblems: string[]; busy: boolean }) {
  const router = useRouter();
  const [mode, setMode] = useState<"dry-run" | "live">("dry-run");
  const [confirm, setConfirm] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const liveBlocked = mode === "live" && (liveProblems.length > 0 || confirm !== CONFIRM);

  async function start() {
    setPending(true);
    setError(null);
    const res = await fetch("/api/runs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mode, confirm }),
    });
    const data = await res.json();
    setPending(false);
    if (!res.ok) {
      setError([data.error, ...(data.problems ?? [])].join(" · "));
      return;
    }
    setConfirm("");
    router.refresh();
  }

  return (
    <div className="panel">
      <div className="row">
        <select value={mode} onChange={(e) => setMode(e.target.value as "dry-run" | "live")}>
          <option value="dry-run">Dry run (fake assistant, no staging traffic)</option>
          <option value="live">Live run on staging (max 100 requests)</option>
        </select>
        {mode === "live" && liveProblems.length === 0 && (
          <input
            placeholder={`Type: ${CONFIRM}`}
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
            style={{ minWidth: 260 }}
          />
        )}
        <button className={mode === "live" ? "danger" : ""} disabled={pending || busy || liveBlocked} onClick={start}>
          {pending ? "Starting…" : busy ? "A run is in progress" : "Start run"}
        </button>
      </div>
      {mode === "live" && liveProblems.length > 0 && (
        <p className="error">Live runs are disabled until these are fixed in the Vercel env: {liveProblems.join("; ")}.</p>
      )}
      {error && <p className="error">{error}</p>}
      <p className="muted" style={{ marginBottom: 0 }}>
        Each run gets a fresh Vercel Sandbox that installs the tools, runs the pipeline behind the budget proxy, and copies
        the reports to private Blob storage. Setup takes about 2 minutes; a full run takes 5 to 15.
      </p>
    </div>
  );
}
