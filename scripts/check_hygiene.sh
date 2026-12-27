#!/usr/bin/env bash
# Look for secrets, personal paths and working files in the files of the current commit. Needs Docker.
set -euo pipefail
folder=$(mktemp -d)
git archive HEAD | tar -x -C "$folder"
# gitleaks 8.30.1. The tests are full of made-up secrets, so a finding there is only counted.
docker run --rm --network none -v "$folder:/repo:ro" \
  ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f \
  dir /repo --redact --no-banner --log-level error --report-format json --report-path - --exit-code 0 > "$folder.json"
jq -r '.[] | "\(.File | ltrimstr("/repo/")):\(.StartLine) \(.RuleID)"' "$folder.json" > "$folder.txt"
echo "made-up secrets in tests: $(grep -c '^tests/' "$folder.txt" || true)"
bad=0
report() { if [ -n "$2" ]; then echo "$1:"; echo "$2"; bad=1; fi; }
report "possible secret" "$(grep -v '^tests/' "$folder.txt" || true)"
report "home folder of a real user" "$(git grep -nIP '(?<![\w.])/(home|Users)/(?!you\b|me\b|user\b|anna\b|alex\b|li\b)[a-z]\w*/' HEAD -- ':!tests' || true)"
report "private host name" "$(git grep -nIE '[a-z0-9-]+\.ts\.net\b' HEAD -- ':!tests' || true)"
report "working file" "$(git ls-files | grep -v '^tests/' | grep -E '(^|/)(HANDOFF|PROJECT-STATUS|\.env|\.hypothesis|junit\.xml)|\.(db|key|pem|jsonl|log|bak)(-|$)' || true)"
exit "$bad"
