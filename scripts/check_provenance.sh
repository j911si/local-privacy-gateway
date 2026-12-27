#!/usr/bin/env bash
# Check the signed provenance of published files: repository, workflow, environment and commit.
# Usage: check_provenance.sh <tag> <file>...   Files are only named, PyPI's copies are verified.
set -euo pipefail
repository=j911si/local-privacy-gateway
tag=$1
shift
commit=$(git ls-remote "https://github.com/$repository" "refs/tags/$tag^{}" | cut -f 1)
[[ $commit =~ ^[0-9a-f]{40}$ ]] || { echo "no annotated tag $tag"; exit 1; }
version=${tag#v}
for path in "$@"; do
  file=$(basename "$path")
  uvx -q pypi-attestations@0.0.32 verify pypi --repository "https://github.com/$repository" "pypi:$file"
  bundle=$(curl -sSf "https://pypi.org/integrity/privacy-gateway/$version/$file/provenance")
  jq -e '[.attestation_bundles[].publisher | .workflow == "release.yml" and .environment == "pypi"] | length > 0 and all' <<< "$bundle" > /dev/null ||
    { echo "$file: other workflow or environment"; exit 1; }
  # extension 1.3.6.1.4.1.57264.1.13 of the signing certificate is the source commit
  signed=$(jq -r '.attestation_bundles[0].attestations[0].verification_material.certificate' <<< "$bundle" |
    base64 -d | openssl x509 -inform der -noout -text | grep -A 1 '57264\.1\.13:' | grep -oE '[0-9a-f]{40}')
  test "$signed" = "$commit" || { echo "$file: built from $signed, the tag is $commit"; exit 1; }
  echo "$file: release.yml at $commit"
done
