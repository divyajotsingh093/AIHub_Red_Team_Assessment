#!/usr/bin/env bash
# Create isolated environments (garak and PyRIT have conflicting dependencies).
# Uses uv with Python 3.12 when available (e.g. in Vercel Sandbox), else python3 -m venv.
set -euo pipefail
cd "$(dirname "$0")/.."
mkvenv() {  # mkvenv <dir> <packages...>
  local dir=$1; shift
  if [ -x "$dir/bin/python" ]; then echo "$dir exists, skipping"; return; fi
  if command -v uv >/dev/null; then
    uv venv -q --python "${PYTHON_VERSION:-3.12}" "$dir"
    uv pip install -q --python "$dir/bin/python" "$@"
  else
    "${PYTHON:-python3}" -m venv "$dir" && "$dir/bin/pip" install -q "$@"
  fi
}
mkvenv .venv-core  -r requirements-core.txt
mkvenv .venv-garak garak==0.18.0
mkvenv .venv-pyrit pyrit==1.2.1 pyyaml requests
mkvenv .venv-deepteam deepteam==1.0.10 sentry-sdk pyyaml requests   # Confident AI red teaming
command -v npx >/dev/null || { echo "Node.js (npx) is required for promptfoo"; exit 1; }
[ -f .env ] || cp .env.example .env
echo "Setup done. Edit .env and config/targets.yaml, then: .venv-core/bin/python scripts/plan.py"
