#!/usr/bin/env bash
#
# Refuses a release tag that is not "v" followed by three numbers, like v0.1.3.
# It does not look at pom.xml, because a release takes its version from the tag.
#
# Usage: ci/check-release-tag.sh <tag>
# Exit:  0 when the tag is well formed, 1 when it is not.
#
set -euo pipefail

TAG="${1:-}"

if [[ ! "${TAG}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "::error::Expected a release tag like v0.1.3, got '${TAG}'" >&2
  exit 1
fi
echo "Tag ${TAG} is a release tag"
