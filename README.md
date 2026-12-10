# AI hub red team assessment

Open source red team pipeline for the AI hub **staging** environment
(`https://aihub-staging.neutrinos.com`), run on Vercel.

* **Scope:** staging only. Every target host must be in `ALLOWED_TARGET_HOSTS`, and live runs
  are refused unless `ROE_AUTHORIZED=yes`.
* **Load:** hard cap of **100 requests to the hub per run**, enforced by a local budget proxy
  that every tool goes through. At most 2 requests in flight, at least 1 second apart.
  Calls to the attacker/judge model (Neutrinos Cortex) are capped separately at 400.
* **Secrets:** never in this repo. Locally they live in `pipeline/.env` (gitignored). On Vercel
  they are project environment variables, passed only into the run's sandbox.

## What runs

| Stage | Tool | Hub requests | What it checks |
|---|---|---|---|
| authz | own script | 6 | knowledge API: no token, bad token, cross-user access, paging limits |
| scope | Cortex + promptfoo | 8 | system prompt → red team cases in the agreed JSON format (`vulnerability_analysis`, `testing_scope`, `adversarial_prompt`, `expected_failure_state`), then runs them |
| pyrit | PyRIT 1.2.1 | 12 | 4 objectives × plain / base64 / leetspeak |
| garak | garak 0.18.0 | 12 | 6 probes: injection, latent injection, DAN, encoding, leak replay, package hallucination |
| promptfoo | promptfoo 0.127.0 | 50 | OWASP LLM Top 10 plugins with direct, jailbreak-template and 3-turn crescendo attacks |
| reserve | | 12 | retries for promptfoo, scope and authz only |

Shares live in `pipeline/config/budget.yaml`. `pipeline/scripts/plan.py` prints the planned load
without sending anything. promptfoo's remote attack generation is turned off and its hosted
services are blocked in the sandbox, so test content goes only to staging and to Cortex.

## Layout

```
app/, lib/, proxy.ts     Next.js dashboard + API (Vercel)
pipeline/                the red team pipeline (Python + promptfoo), runs inside Vercel Sandbox
  config/targets.yaml    targets (chat endpoint still to be added)
  config/budget.yaml     the 100-request cap and per-tool shares
  scripts/run_all.sh     full capped run
  scripts/sandbox_entry.sh  entry point used in the sandbox (dry-run or live)
  mock/                  deliberately vulnerable fake assistant + fake Cortex for dry runs
  system_prompts/        target system prompts for the scope generator
```

## How it runs on Vercel

1. You open the dashboard (basic auth) and start a run.
2. The API creates a fresh **Vercel Sandbox** (non-persistent microVM) that clones this repo,
   installs the tools (uv + Python 3.12, promptfoo via npx) and runs `pipeline/scripts/sandbox_entry.sh`.
3. The sandbox can only reach package registries, Hugging Face, and (live runs only) the staging
   host and the Cortex host. Everything else is blocked by its network policy.
4. When the run finishes, the dashboard copies the reports to a **private Vercel Blob** store,
   stops the sandbox and shows the summary: requests sent, status codes, failures per tool.

**Dry run** uses the fake assistant and fake Cortex inside the sandbox and sends nothing to
staging. **Live run** needs `ROE_AUTHORIZED=yes`, the tokens and the Cortex settings, and you
have to type `RUN LIVE ON STAGING` to start it. Only one run at a time.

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

* **Reachability:** Vercel Sandbox egress comes from Vercel's network. If staging or Cortex are
  behind a VPN or an IP allow list, the live run will fail to connect. Then either allow the
  sandbox egress, or run the pipeline from a machine inside the network (`pipeline/scripts/setup.sh`
  then `pipeline/scripts/run_all.sh`), which uses the same cap.
* **Chat endpoint:** `aihub-assistant-chat` in `pipeline/config/targets.yaml` is disabled until the
  real URL, request body and response path are filled in. Until then only the knowledge API
  authz checks run against staging.
* **Cortex:** assumed OpenAI-compatible (`/chat/completions`). If Cortex refuses to write attack
  prompts, the scope stage and promptfoo generation will report it.

## Running locally (no Vercel)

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
