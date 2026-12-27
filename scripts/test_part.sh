#!/usr/bin/env bash
# Run one part of the test suite: test_part.sh proxy|values|rest [pytest options]
set -euo pipefail
values=(
  tests/unit/test_replace_check_consistency.py
  tests/unit/test_known_values_vs_real_text.py
  tests/unit/test_provider_key_boundaries.py
  tests/unit/test_tax_id_grouped.py
  tests/unit/test_env_secrets.py
)
ls "${values[@]}" > /dev/null # a renamed file must not drop out unnoticed
part=$1
shift
case $part in
  proxy) uv run pytest tests/proxy tests/integration "$@" ;;
  values) uv run pytest "${values[@]}" "$@" ;;
  rest) uv run pytest tests --ignore=tests/proxy --ignore=tests/integration "${values[@]/#/--ignore=}" "$@" ;;
  *) echo "unknown part $part" && exit 2 ;;
esac
