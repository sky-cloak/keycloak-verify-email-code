#!/usr/bin/env bash
#
# Runs ci/check-release-tag.sh with the right release tag and with wrong ones.
# Takes the version from the text of pom.xml, not from Maven as the script does, so a version
# the script reads wrongly fails here and not on release day.
#
# Usage: ci/check-release-tag-test.sh
#
set -euo pipefail

VERSION=$(perl -0777 -ne 'print $1 if m{<artifactId>keycloak-verify-email-code</artifactId>\s*<version>([^<]+)</version>}' pom.xml)
[[ -n "${VERSION}" ]] || { echo "ERROR: no extension version found in pom.xml" >&2; exit 1; }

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

check "v${VERSION}" 0 "Tag v${VERSION} matches the project version"
check "v${VERSION}.1" 1 "Expected tag v${VERSION}, got 'v${VERSION}.1'"
check "${VERSION}" 1 "Expected tag v${VERSION}, got '${VERSION}'"
