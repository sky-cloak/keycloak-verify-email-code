#!/usr/bin/env bash
#
# Runs ci/check-release-tag.sh with good release tags and with bad ones, so a mistake in the check
# fails here and not on release day.
#
# Usage: ci/check-release-tag-test.sh
#
set -euo pipefail

# Prints the script's output after a label, or CI would show an expected refusal as an error.
check() {
  local tag="$1" expected_rc="$2" expected_output="$3" rc=0 output
  output=$(ci/check-release-tag.sh "${tag}" 2>&1) || rc=$?
  if [[ "${rc}" != "${expected_rc}" || "${output}" != *"${expected_output}"* ]]; then
    echo "FAIL: tag '${tag}': expected exit ${expected_rc} and '${expected_output}', got exit ${rc} and '${output}'" >&2
    exit 1
  fi
  echo "PASS: tag '${tag}' gives exit ${rc}: ${output}"
}

for tag in "v0.1.3" "v10.20.30"; do
  check "${tag}" 0 "Tag ${tag} is a release tag"
done
for tag in "0.1.3" "v0.1" "v0.1.x" "v0.1.3.4" "v0.2.0-rc.1" "vv0.1.3" ""; do
  check "${tag}" 1 "Expected a release tag like v0.1.3, got '${tag}'"
done
