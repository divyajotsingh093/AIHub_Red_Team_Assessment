// Upload a local run's reports to the dashboard's private Blob store, so it shows up in the dashboard.
// Usage (from the repo root, after `npm install`):
//   BLOB_READ_WRITE_TOKEN=... node pipeline/scripts/upload_report.mjs <RUN_ID> <mode>
// Uploads runs/<RUN_ID>/meta.json, summary.json (if any) and reports.tgz. Nothing else.
import { put } from "@vercel/blob";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

const [id, mode = "live"] = process.argv.slice(2);
if (!/^\d{8}T\d{6}Z$/.test(id ?? "")) throw new Error("Usage: upload_report.mjs <RUN_ID> <mode>");
if (!process.env.BLOB_READ_WRITE_TOKEN) throw new Error("BLOB_READ_WRITE_TOKEN is not set");
const dir = join("pipeline", "reports", id);
if (!existsSync(dir)) throw new Error(`${dir} not found`);

const opts = (contentType) => ({ access: "private", contentType, allowOverwrite: true, addRandomSuffix: false });
const tgz = execFileSync("tar", ["-czf", "-", "-C", join("pipeline", "reports"), id], { maxBuffer: 512 * 1024 * 1024 });
await put(`runs/${id}/reports.tgz`, tgz, opts("application/gzip"));
const summary = join(dir, "summary.json");
if (existsSync(summary)) await put(`runs/${id}/summary.json`, readFileSync(summary), opts("application/json"));
const meta = { id, mode, status: "done", sandboxName: "local", startedAt: new Date().toISOString(),
  finishedAt: new Date().toISOString(), hasReport: true };
await put(`runs/${id}/meta.json`, JSON.stringify(meta, null, 2), opts("application/json"));
console.log(`Uploaded run ${id} to the dashboard's Blob store.`);
