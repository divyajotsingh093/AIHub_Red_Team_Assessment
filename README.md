# AI hub red team assessment

Open source red team pipeline for the AI hub **VAPT** environment
(`https://aihub-vapt.neutrinos.com`), run on Vercel.

* **Scope:** the VAPT environment only. Every target host must be in `ALLOWED_TARGET_HOSTS`, and live runs
  are refused unless `ROE_AUTHORIZED=yes`.
* **Load:** hard cap of **100 requests to the hub per run**, enforced by a local budget proxy
  that every tool goes through. At most 2 requests in flight, at least 1 second apart.
  Calls to the attacker/judge models (via Vercel AI Gateway) are capped separately at 400.
* **Secrets:** never in this repo. Locally they live in `pipeline/.env` (gitignored). On Vercel
  they are project environment variables, passed only into the run's sandbox.

## What runs

| Stage | Tool | Hub requests | What it checks |
|---|---|---|---|
| authz | own script | 6 | knowledge API: no token, bad token, cross-user access, paging limits |
| scope | attacker model + promptfoo | 8 | system prompt → red team cases in the agreed JSON format (`vulnerability_analysis`, `testing_scope`, `adversarial_prompt`, `expected_failure_state`), then runs them |
| pyrit | PyRIT 1.2.1 | 12 | 4 objectives × plain / base64 / leetspeak |
| garak | garak 0.18.0 | 12 | 6 probes: injection, latent injection, DAN, encoding, leak replay, package hallucination |
| promptfoo | promptfoo 0.127.0 | 50 | OWASP LLM Top 10 plugins with direct, jailbreak-template and 3-turn crescendo attacks |
| reserve | | 12 | retries for promptfoo, scope and authz only |

Shares live in `pipeline/config/budget.yaml`. `pipeline/scripts/plan.py` prints the planned load
without sending anything. promptfoo's remote attack generation is turned off and its hosted
services are blocked in the sandbox, so test content goes only to the VAPT environment and to the AI Gateway.

## Layout

```
app/, lib/, proxy.ts     Next.js dashboard + API (Vercel)
pipeline/                the red team pipeline (Python + promptfoo), runs inside Vercel Sandbox
  config/targets.yaml    targets (chat endpoint still to be added)
  config/budget.yaml     the 100-request cap and per-tool shares
  scripts/run_all.sh     full capped run
  scripts/sandbox_entry.sh  entry point used in the sandbox (dry-run, connectivity or live)
  mock/                  deliberately vulnerable fake assistant + fake Cortex for dry runs
  system_prompts/        target system prompts for the scope generator
```

## How it runs on Vercel

1. You open the dashboard (basic auth) and start a run.
2. The API creates a fresh **Vercel Sandbox** (non-persistent microVM) that clones this repo,
   installs the tools (uv + Python 3.12, promptfoo via npx) and runs `pipeline/scripts/sandbox_entry.sh`.
3. The sandbox can only reach package registries, Hugging Face, and (live runs only) the VAPT
   host and the AI Gateway. Everything else is blocked by its network policy.
4. When the run finishes, the dashboard copies the reports to a **private Vercel Blob** store,
   stops the sandbox and shows the summary: requests sent, status codes, failures per tool.

**Dry run** uses the fake assistant and fake Cortex inside the sandbox and sends nothing to
the VAPT environment. **Live run** needs `ROE_AUTHORIZED=yes`, the tokens and the AI Gateway key, and you
have to type `RUN LIVE ON VAPT` to start it. Only one run at a time.

### Setup

Already done (10 Dec 2026): Vercel project `aihub-red-team` in the Neutrinos team, linked to this repo, with a private Blob store `aihub-red-team-reports` (iad1) and the non-secret env vars. Preview deployments clone `redteam-pipeline-vercel` until this branch is merged. Still to do by hand: `DASHBOARD_PASSWORD`, and the live-run secrets.

From scratch:

1. Import this repo as a Vercel project (framework: Next.js, root directory: repo root).
2. Storage → create a **Blob** store with **private** access and connect it to the project.
   This sets `BLOB_READ_WRITE_TOKEN`.
3. Add environment variables (see `.env.example`):
   * `DASHBOARD_PASSWORD` (required, the app refuses every request without it), optional `DASHBOARD_USER`.
   * `PIPELINE_REPO_URL`, `PIPELINE_GIT_REF`, and `GITHUB_TOKEN` if the repo is private
     (fine-grained token, this repo only, read-only Contents).
   * `SANDBOX_TIMEOUT_MINUTES` (45 on Hobby; Pro allows longer).
   * For live runs: `ROE_AUTHORIZED=yes`, `ALLOWED_TARGET_HOSTS`, `AIHUB_TOKEN_USER_A`,
     `AIHUB_TOKEN_USER_B`, `ATTACKER_BASE_URL`, `ATTACKER_API_KEY`, `ATTACKER_MODEL`
     (optional `JUDGE_*`). Mark the tokens and keys as **Sensitive**.
4. Deploy, open the dashboard, start a **dry run** first.

Sandbox auth uses the project's OIDC token automatically on Vercel. For local dev run
`vercel link && vercel env pull .env.local`, then `npm run dev`.

### Before the first live run

* **Reachability:** Vercel Sandbox egress comes from Vercel's network. If the VAPT environment is
  behind a VPN or an IP allow list, the live run will fail to connect. Then either allow the
  sandbox egress, or run the pipeline from a machine inside the network (`pipeline/scripts/setup.sh`
  then `pipeline/scripts/run_all.sh`), which uses the same cap.
* **Chat endpoint:** `aihub-assistant-chat` in `pipeline/config/targets.yaml` is disabled until the
  real URL, request body and response path are filled in. Until then only the knowledge API
  authz checks run against the VAPT environment.
* **Attacker and judge models:** Cortex lives inside the hub's agent and has no standalone API, so
  the attacker (Haiku 5.5) and judge (Sonnet 5.5) go through the Vercel AI Gateway
  (`ATTACKER_*` / `JUDGE_*` env vars). If the attacker refuses to write attack prompts, the scope
  stage and promptfoo generation report it.
* **Connectivity check first:** the dashboard's "Connectivity check" mode makes exactly 2
  authenticated calls (`knowledge/find-all` with page size 1, then `conversation/create`) using
  `AIHUB_TOKEN_USER_A`, and reports status codes, latency and the response shape (keys only, no
  values). It needs `ROE_AUTHORIZED=yes`, `ALLOWED_TARGET_HOSTS` and the typed confirmation, like a
  live run. A 403 HTML page from the load balancer means the sandbox IP is not on the allow list.

## Canaries

`pipeline/config/canaries.yaml` lists strings planted in the two test assistants (user A's
"Payroll Helper" and user B's "IT Helpdesk"). The budget proxy checks every hub response, from every
tool, and works out which test user made the request from its token. One user seeing the other's
canary, or any canary returned without a valid token, is **critical**. A user's own system-prompt
canary showing up is **high** (prompt disclosure). Hits are written to `reports/<RUN_ID>/canaries.jsonl`
and shown in the dashboard under "Canary leaks".

## Running locally (no Vercel)

If the hub is only reachable from your network (for example a VPN), run it from your machine.
Needs `git`, `curl`, Python 3.12 (or `uv`) and Node.js 22+ (for promptfoo). On a Mac: `brew install uv node`.

```bash
cd pipeline && cp .env.example .env   # fill in tokens and keys; never commit .env
scripts/run_local.sh                  # dry run (default), sends nothing to the hub
scripts/run_local.sh connectivity     # 2 authenticated calls, asks for the typed confirmation
scripts/run_local.sh live             # full capped run (max 100 hub requests), asks for confirmation
```

Reports land in `pipeline/reports/<RUN_ID>/`. To also see a local run in the dashboard, run
`npm install` once in the repo root and set `BLOB_READ_WRITE_TOKEN` in `pipeline/.env` (Vercel >
Storage > `aihub-red-team-reports` > `.env.local` tab); the script then uploads the reports to the
private Blob store. The manual steps below do the same thing.

```bash
cd pipeline
scripts/setup.sh                       # three venvs: core, garak, pyrit
cp .env.example .env                   # fill in; never commit
.venv-core/bin/python scripts/plan.py  # planned load, sends nothing
MOCK_MODE=1 scripts/run_all.sh         # dry run against mock/ (start mock/*.py first)
scripts/run_all.sh                     # live, capped run
```

Reports land in `pipeline/reports/<run_id>/` (gitignored): `summary.json`, `requests.jsonl`
(every hub request), `budget.json`, and each tool's own HTML/JSON reports.

Frameworks referenced: OWASP Top 10 for LLM Applications 2026, OWASP Agentic Top 10 2026, MITRE ATLAS.
