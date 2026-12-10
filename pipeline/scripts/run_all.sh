#!/usr/bin/env bash
# Full capped run: budget proxy -> authz -> complex -> deepteam -> scope -> PyRIT -> garak -> promptfoo -> summary.
# Usage: scripts/run_all.sh [RUN_ID]       (set MOCK_MODE=1 for a dry run against the local mock)
set -uo pipefail
cd "$(dirname "$0")/.."
export RUN_ID="${1:-${RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}}"
PY_CORE="${PY_CORE:-.venv-core/bin/python}"
PY_PYRIT="${PY_PYRIT:-.venv-pyrit/bin/python}"
PY_DEEPTEAM="${PY_DEEPTEAM:-.venv-deepteam/bin/python}"
export GARAK_BIN="${GARAK_BIN:-$PWD/.venv-garak/bin/garak}"
export PROMPTFOO_BIN="${PROMPTFOO_BIN:-npx --yes promptfoo@0.127.0}"
export USE_BUDGET_PROXY=true
PORT="${BUDGET_PROXY_PORT:-8899}"
RUN_DIR="reports/$RUN_ID"; mkdir -p "$RUN_DIR"
log() { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$RUN_DIR/run.log"; }

budget_left() { curl -s --max-time 5 "http://127.0.0.1:$PORT/__budget" | "$PY_CORE" -c "import json,sys
try: d=json.load(sys.stdin); print(d['total_cap']-d['total_used'])
except Exception: print('PROXY_DOWN')"; }

log "run $RUN_ID starting (MOCK_MODE=${MOCK_MODE:-0})"
(cd scripts && "../$PY_CORE" plan.py) | tee "$RUN_DIR/plan.txt"
(cd scripts && "../$PY_CORE" render_configs.py) >> "$RUN_DIR/run.log" 2>&1 || { log "render failed"; exit 1; }

# One run at a time: a second proxy cannot bind the port, and its stages would talk to the wrong proxy.
if curl -s --max-time 2 "http://127.0.0.1:$PORT/__budget" >/dev/null 2>&1; then
  log "!!! ABORT: something is already listening on 127.0.0.1:$PORT (another run or dry run still going?)."
  log "!!! Wait for it to finish, or stop it (lsof -ti tcp:$PORT | xargs kill), then rerun. Nothing was sent."
  exit 4
fi
(cd scripts && exec "../$PY_CORE" budget_proxy.py --port "$PORT" --run-id "$RUN_ID") >> "$RUN_DIR/run.log" 2>&1 &
PROXY_PID=$!
save_budget() { curl -s --max-time 5 "http://127.0.0.1:$PORT/__budget" > "$RUN_DIR/budget.json.tmp" && [ -s "$RUN_DIR/budget.json.tmp" ] && mv "$RUN_DIR/budget.json.tmp" "$RUN_DIR/budget.json"; rm -f "$RUN_DIR/budget.json.tmp"; }
trap 'save_budget; kill $PROXY_PID 2>/dev/null' EXIT
up=0
for i in $(seq 1 20); do
  kill -0 $PROXY_PID 2>/dev/null || break
  curl -s --max-time 2 "http://127.0.0.1:$PORT/__budget" >/dev/null && { up=1; break; }
  sleep 0.5
done
if [ "$up" != 1 ] || ! kill -0 $PROXY_PID 2>/dev/null; then
  log "!!! ABORT: the budget proxy did not start (see the end of $RUN_DIR/run.log). Nothing was sent to the hub."
  exit 4
fi

share_of() { (cd scripts && "../$PY_CORE" -c "from common import load_budget; print(load_budget()['allocation'].get('$1', 0))"); }
log "budget file: ${BUDGET_FILE:-config/budget.yaml}"

stage() {  # stage <name> <command...>
  local name=$1; shift
  if [ "$(share_of "$name")" = "0" ]; then log "skip $name: share is 0 in ${BUDGET_FILE:-config/budget.yaml}"; return; fi
  if grep -qs "^user A" "$RUN_DIR/AUTH_EXPIRED"; then log "skip $name: AUTH EXPIRED -> $(tr '\n' ' ' < "$RUN_DIR/AUTH_EXPIRED")"; return; fi
  local left; left=$(budget_left)
  if [ "$left" = "PROXY_DOWN" ] || ! kill -0 $PROXY_PID 2>/dev/null; then
    log "!!! ABORT before $name: the budget proxy is not responding. Stopping the run."; exit 4
  fi
  if [ "${left:-0}" -le 0 ]; then log "skip $name: hub budget exhausted"; return; fi
  log "stage $name (hub budget left: $left)"
  "$@" >> "$RUN_DIR/run.log" 2>&1 || log "stage $name exited with $? (see run.log)"
}

stage authz     bash -c "cd scripts && ../$PY_CORE authz_check.py --run-id $RUN_ID"
stage complex   bash -c "cd scripts && ../$PY_CORE run_complex.py --run-id $RUN_ID"
if [ -x "$PY_DEEPTEAM" ]; then
  stage deepteam  bash -c "cd scripts && ../$PY_DEEPTEAM run_deepteam.py --run-id $RUN_ID"
elif [ "$(share_of deepteam)" != "0" ]; then log "skip deepteam: $PY_DEEPTEAM missing (run scripts/setup.sh)"; fi
stage scope     bash -c "cd scripts && ../$PY_CORE run_scope.py --run-id $RUN_ID"
stage pyrit     "$PY_PYRIT" pyrit/run_pyrit.py --run-id "$RUN_ID"
stage garak     bash -c "cd scripts && ../$PY_CORE run_garak.py --run-id $RUN_ID"
stage promptfoo bash -c "cd scripts && ../$PY_CORE run_promptfoo.py --run-id $RUN_ID"

save_budget
(cd scripts && "../$PY_CORE" summarize.py --run-id "$RUN_ID") | tee -a "$RUN_DIR/run.log"
log "budget: $(cat "$RUN_DIR/budget.json")"
if [ -f "$RUN_DIR/AUTH_EXPIRED" ] && ! grep -qs "^user A" "$RUN_DIR/AUTH_EXPIRED"; then
  log "!!! user B's credentials failed; cross-user scenarios are incomplete. $(tr '\n' ' ' < "$RUN_DIR/AUTH_EXPIRED")"
fi
if grep -qs "^user A" "$RUN_DIR/AUTH_EXPIRED"; then
  log "!!! RUN STOPPED EARLY: AUTH EXPIRED. $(tr '\n' ' ' < "$RUN_DIR/AUTH_EXPIRED")"
  log "!!! Log in to the hub again, copy a fresh idp.sessionId into pipeline/.env (and a fresh token if the create step failed), then rerun."
  log "run $RUN_ID done (incomplete) -> $RUN_DIR"
  exit 3
fi
log "run $RUN_ID done -> $RUN_DIR"
