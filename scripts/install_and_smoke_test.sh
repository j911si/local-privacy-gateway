#!/usr/bin/env bash
# Install a wheel, an sdist or a requirement such as privacy-gateway==1.2.3 into a new environment and use it.
# Usage: install_and_smoke_test.sh <wheel, sdist or requirement> <expected version>
set -euo pipefail
folder=$(mktemp -d)
uv venv -q --no-project --python 3.12 "$folder/venv"
if [ -d "$folder/venv/Scripts" ]; then scripts="$folder/venv/Scripts"; else scripts="$folder/venv/bin"; fi
uv pip install --refresh-package privacy-gateway --python "$folder/venv" "$1" starlette uvicorn httpx
"$scripts/python" -I "$(dirname "$0")/smoke_test.py" "$scripts" "$2"
