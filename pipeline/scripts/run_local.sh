#!/usr/bin/env bash
# Run the pipeline from your own machine (for example while on the office VPN).
#   scripts/run_local.sh                 dry run: fake assistant + fake attacker, sends nothing to VAPT (default)
#   scripts/run_local.sh connectivity    exactly 2 authenticated calls to VAPT, no attack content
#   scripts/run_local.sh chat-check      the 2 calls above plus one "hello" chat message (3 requests)
#   scripts/run_local.sh live            full capped run on VAPT (max 100 hub requests)
#   scripts/run_local.sh confident-dry-run   DeepTeam (Confident AI) profile against the fake assistant; uploads nothing
#   scripts/run_local.sh confident-live      DeepTeam profile on VAPT (max 100 hub requests); uploads to Confident AI
#                                            only if CONFIDENT_UPLOAD=yes and CONFIDENT_API_KEY are set in .env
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
export DEEPTEAM_TELEMETRY_OPT_OUT=YES DEEPEVAL_TELEMETRY_OPT_OUT=YES
case "$MODE" in confident-*) export BUDGET_FILE=config/budget.confident.yaml; MODE="${MODE#confident-}";;
  *) unset CONFIDENT_UPLOAD;; esac   # only the confident profile may upload

# promptfoo needs Node ^22.22.2, ^24.15.0 or >=26. If the first node on PATH (e.g. an nvm default) is
# too old, fall back to Homebrew's node when that one is new enough.
node_ok() { "$1" -e 'const [a,b,c]=process.versions.node.split(".").map(Number);process.exit(a>=26||(a===24&&(b>15||(b===15&&c>=0)))||(a===22&&(b>22||(b===22&&c>=2)))?0:1)' 2>/dev/null; }
if ! node_ok node; then
  for d in /opt/homebrew/bin /usr/local/bin; do
    if [ -x "$d/node" ] && node_ok "$d/node"; then export PATH="$d:$PATH"; echo "Using $("$d/node" -v) from $d (promptfoo needs a newer Node than $(node -v 2>/dev/null))."; break; fi
  done
  node_ok node || echo "WARNING: Node $(node -v 2>/dev/null) is too old for promptfoo (needs ^22.22.2, ^24.15.0 or >=26); promptfoo will be skipped."
fi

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
    export COMPLEX_EXTRA_WATCH=CANARY-7731   # the mock's own secret, so the complex stage can show a detection
    export CONFIDENT_UPLOAD=no; unset CONFIDENT_API_KEY   # dry runs never upload to Confident AI
    bash scripts/run_all.sh "$RUN_ID"
    ;;
  *) echo "Unknown mode: $MODE (use dry-run, connectivity, chat-check, live, confident-dry-run or confident-live)"; exit 1;;
esac
echo
echo "Reports: pipeline/reports/$RUN_ID/"
# Optional: copy the reports to the dashboard (set BLOB_READ_WRITE_TOKEN in .env; needs `npm install` in the repo root).
if [ -n "${BLOB_READ_WRITE_TOKEN:-}" ] && [ -d ../node_modules/@vercel/blob ]; then
  (cd .. && node pipeline/scripts/upload_report.mjs "$RUN_ID" "$MODE") || echo "Upload to the dashboard failed; reports are still local."
fi
[ -f "reports/$RUN_ID/summary.json" ] && echo "Summary: pipeline/reports/$RUN_ID/summary.json"
