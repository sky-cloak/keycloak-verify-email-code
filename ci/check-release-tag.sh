#!/usr/bin/env bash
#
# Refuses a release tag that is not "v" followed by the project version in pom.xml.
#
# Usage: ci/check-release-tag.sh <tag>
# Exit:  0 when the tag matches, 1 when it does not.
#
set -euo pipefail

TAG="${1:-}"
# Maven prints its errors to the captured output, so show them when it fails.
VERSION=$(mvn -q -Dstyle.color=never org.apache.maven.plugins:maven-help-plugin:3.5.1:evaluate -Dexpression=project.version -DforceStdout) || { echo "${VERSION}" >&2; exit 1; }

if [[ "${TAG}" != "v${VERSION}" ]]; then
  echo "::error::Expected tag v${VERSION}, got '${TAG}'" >&2
  exit 1
fi
echo "Tag ${TAG} matches the project version"
