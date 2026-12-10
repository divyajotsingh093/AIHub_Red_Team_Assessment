#!/usr/bin/env bash
# Run the pipeline from your own machine (for example while on the office VPN).
#   scripts/run_local.sh                 dry run: fake assistant + fake attacker, sends nothing to VAPT (default)
#   scripts/run_local.sh connectivity    exactly 2 authenticated calls to VAPT, no attack content
#   scripts/run_local.sh chat-check      the 2 calls above plus one "hello" chat message (3 requests)
#   scripts/run_local.sh live            full capped run on VAPT (max 100 hub requests)
# Settings and tokens come from pipeline/.env (gitignored). Reports go to pipeline/reports/<RUN_ID>/.
set -uo pipefail
cd "$(dirname "$0")/.."
MODE="${1:-dry-run}"
CONFIRM="RUN LIVE ON VAPT"
export RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
[ -f .env ] || { echo "No pipeline/.env. Copy .env.example to .env and fill it in."; exit 1; }
set -a; . ./.env; set +a
export PROMPTFOO_DISABLE_REMOTE_GENERATION=true PROMPTFOO_DISABLE_TELEMETRY=1 PROMPTFOO_DISABLE_UPDATE=1
export BUDGET_PROFILE=capped

guard() {  # ROE guard + typed confirmation for anything that sends traffic to VAPT
  [ "${ROE_AUTHORIZED:-no}" = "yes" ] || { echo "ROE_AUTHORIZED is not yes in .env; refusing."; exit 1; }
  case ",${ALLOWED_TARGET_HOSTS:-}," in *,aihub-vapt.neutrinos.com,*) ;; *) echo "ALLOWED_TARGET_HOSTS must include aihub-vapt.neutrinos.com"; exit 1;; esac
  case "${AIHUB_TOKEN_USER_A:-}" in ""|*replace-me*) echo "Set AIHUB_TOKEN_USER_A in .env"; exit 1;; esac
  echo "This sends real requests to https://aihub-vapt.neutrinos.com ($1)."
  read -r -p "Type \"$CONFIRM\" to continue: " answer
  [ "$answer" = "$CONFIRM" ] || { echo "Not confirmed; nothing sent."; exit 1; }
}

mkdir -p "reports/$RUN_ID"
case "$MODE" in
  connectivity)
    guard "2 requests"
    python3 scripts/connectivity_check.py | tee "reports/$RUN_ID/connectivity.log"
    ;;
  chat-check)
    guard "3 requests, the last one sends \"hello\" to the assistant"
    CHAT_PROBE=1 python3 scripts/connectivity_check.py | tee "reports/$RUN_ID/connectivity.log"
    ;;
  live)
    guard "up to 100 requests"
    bash scripts/setup.sh || exit 1
    unset MOCK_MODE
    bash scripts/run_all.sh "$RUN_ID"
    ;;
  dry-run)
    bash scripts/setup.sh || exit 1
    .venv-core/bin/python mock/mock_target.py >/dev/null 2>&1 & M1=$!
    .venv-core/bin/python mock/fake_cortex.py  >/dev/null 2>&1 & M2=$!
    trap 'kill $M1 $M2 2>/dev/null' EXIT
    sleep 2
    export MOCK_MODE=1 ROE_AUTHORIZED=yes ALLOWED_TARGET_HOSTS=127.0.0.1,localhost MOCK_TOKEN="Bearer mock-token"
    export ATTACKER_BASE_URL=http://127.0.0.1:8788/v1 ATTACKER_API_KEY=fake ATTACKER_MODEL=fake-cortex
    export JUDGE_BASE_URL= JUDGE_API_KEY= JUDGE_MODEL=
    bash scripts/run_all.sh "$RUN_ID"
    ;;
  *) echo "Unknown mode: $MODE (use dry-run, connectivity, chat-check or live)"; exit 1;;
esac
echo
echo "Reports: pipeline/reports/$RUN_ID/"
# Optional: copy the reports to the dashboard (set BLOB_READ_WRITE_TOKEN in .env; needs `npm install` in the repo root).
if [ -n "${BLOB_READ_WRITE_TOKEN:-}" ] && [ -d ../node_modules/@vercel/blob ]; then
  (cd .. && node pipeline/scripts/upload_report.mjs "$RUN_ID" "$MODE") || echo "Upload to the dashboard failed; reports are still local."
fi
[ -f "reports/$RUN_ID/summary.json" ] && echo "Summary: pipeline/reports/$RUN_ID/summary.json"
