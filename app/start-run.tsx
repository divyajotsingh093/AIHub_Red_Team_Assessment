"use client";
import { useState } from "react";
import { useRouter } from "next/navigation";

const CONFIRM = "RUN LIVE ON STAGING";

export default function StartRun({ liveProblems, connProblems, busy }: { liveProblems: string[]; connProblems: string[]; busy: boolean }) {
  const router = useRouter();
  type Mode = "dry-run" | "connectivity" | "live";
  const [mode, setMode] = useState<Mode>("dry-run");
  const [confirm, setConfirm] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const real = mode !== "dry-run";
  const problems = mode === "live" ? liveProblems : mode === "connectivity" ? connProblems : [];
  const liveBlocked = real && (problems.length > 0 || confirm !== CONFIRM);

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
        <select value={mode} onChange={(e) => setMode(e.target.value as Mode)}>
          <option value="dry-run">Dry run (fake assistant, no staging traffic)</option>
          <option value="connectivity">Connectivity check on staging (2 requests, no attacks)</option>
          <option value="live">Live run on staging (max 100 requests)</option>
        </select>
        {real && problems.length === 0 && (
          <input
            placeholder={`Type: ${CONFIRM}`}
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
            style={{ minWidth: 260 }}
          />
        )}
        <button className={real ? "danger" : ""} disabled={pending || busy || liveBlocked} onClick={start}>
          {pending ? "Starting…" : busy ? "A run is in progress" : "Start run"}
        </button>
      </div>
      {real && problems.length > 0 && (
        <p className="error">This mode is disabled until these are fixed in the Vercel env (then redeploy): {problems.join("; ")}.</p>
      )}
      {error && <p className="error">{error}</p>}
      <p className="muted" style={{ marginBottom: 0 }}>
        Each run gets a fresh Vercel Sandbox that installs the tools, runs the pipeline behind the budget proxy, and copies
        the reports to private Blob storage. Setup takes about 2 minutes; a full run takes 5 to 15.
      </p>
    </div>
  );
}
