#!/usr/bin/env bash
# Run one part of the test suite: test_part.sh proxy|values|patterns1|patterns2|rest [pytest options]
# test_part.sh check: the parts together are the whole suite and no test is in two of them.
set -euo pipefail
values=(
  tests/unit/test_replace_check_consistency.py
  tests/unit/test_known_values_vs_real_text.py
  tests/unit/test_provider_key_boundaries.py
  tests/unit/test_tax_id_grouped.py
  tests/unit/test_env_secrets.py
)
patterns=tests/unit/test_regex_linearity.py # half of the time on Linux and macOS
ls "$patterns" "${values[@]}" > /dev/null # a renamed file must not drop out unnoticed
part=$1
shift
case $part in
  proxy) uv run pytest tests/proxy tests/integration "$@" ;;
  values) uv run pytest "${values[@]}" "$@" ;;
  patterns1) uv run pytest "$patterns" -k test_password_rules "$@" ;;
  patterns2) uv run pytest "$patterns" -k "not test_password_rules" "$@" ;;
  rest) uv run pytest tests --ignore=tests/proxy --ignore=tests/integration --ignore="$patterns" "${values[@]/#/--ignore=}" "$@" ;;
  check)
    list=$(mktemp)
    tests() { grep :: | LC_ALL=C sort; }
    uv run pytest --collect-only -q | tests > "$list"
    for part in proxy values patterns1 patterns2 rest; do "$0" "$part" --collect-only -q; done | tests | diff "$list" -
    echo "$(wc -l < "$list") tests, each in one part"
    ;;
  *) echo "unknown part $part" && exit 2 ;;
esac
