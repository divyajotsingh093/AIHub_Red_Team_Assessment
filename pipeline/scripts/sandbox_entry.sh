#!/usr/bin/env bash
# Entry point used by the Vercel app inside a Vercel Sandbox.
#   RUN_MODE=dry-run : local mock assistant + fake Cortex inside the sandbox. Sends nothing to the staging environment.
#   RUN_MODE=connectivity : exactly 2 authenticated calls (find-all, conversation/create), no attack content, no setup.
#   RUN_MODE=live    : real staging targets from config/targets.yaml, capped by config/budget.yaml.
# Secrets arrive as environment variables from the Vercel project; nothing is written to the repo.
# Output: /vercel/sandbox/out/<RUN_ID>.tgz and /vercel/sandbox/out/<RUN_ID>.status (running|done|failed)
set -uo pipefail
cd "$(dirname "$0")/.."
: "${RUN_ID:?RUN_ID is required}"
OUT="${SANDBOX_OUT:-/vercel/sandbox/out}"; mkdir -p "$OUT" "reports/$RUN_ID"
echo running > "$OUT/$RUN_ID.status"
finish() {
  tar -czf "$OUT/$RUN_ID.tgz" -C reports "$RUN_ID" 2>/dev/null
  echo "$1" > "$OUT/$RUN_ID.status"
}
if [ "${RUN_MODE:-dry-run}" = "connectivity" ]; then
  { python3 scripts/connectivity_check.py; } > "reports/$RUN_ID/sandbox.log" 2>&1 && finish done || finish failed
  exit 0
fi
{
  echo "[sandbox] setup"
  bash scripts/setup.sh || { echo "[sandbox] setup failed"; finish failed; exit 1; }
  rm -f .env   # all config comes from the environment in the sandbox
  if [ "${RUN_MODE:-dry-run}" = "dry-run" ]; then
    echo "[sandbox] dry run: starting mock assistant and fake Cortex"
    .venv-core/bin/python mock/mock_target.py >/dev/null 2>&1 &
    .venv-core/bin/python mock/fake_cortex.py  >/dev/null 2>&1 &
    sleep 2
    export MOCK_MODE=1 ROE_AUTHORIZED=yes ALLOWED_TARGET_HOSTS=127.0.0.1,localhost
    export MOCK_TOKEN="Bearer mock-token"
    export ATTACKER_BASE_URL=http://127.0.0.1:8788/v1 ATTACKER_API_KEY=fake ATTACKER_MODEL=fake-cortex
    export JUDGE_BASE_URL= JUDGE_API_KEY= JUDGE_MODEL=
  else
    [ "${ROE_AUTHORIZED:-no}" = "yes" ] || { echo "[sandbox] ROE_AUTHORIZED is not yes; refusing live run"; finish failed; exit 1; }
    unset MOCK_MODE
  fi
  export PROMPTFOO_DISABLE_REMOTE_GENERATION=true PROMPTFOO_DISABLE_TELEMETRY=1 PROMPTFOO_DISABLE_UPDATE=1
  export BUDGET_PROFILE=capped
  bash scripts/run_all.sh "$RUN_ID"
} > "reports/$RUN_ID/sandbox.log" 2>&1
finish done
