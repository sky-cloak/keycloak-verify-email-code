#!/usr/bin/env bash
#
# Builds and unit-tests the provider jar with the version of a release tag (v0.1.3 gives 0.1.3),
# then fails unless the jar carries that version.
# Replaces the version in the checkout's pom.xml. The release never commits that change.
#
# Usage: ci/build-release.sh <tag> [maven options]
#
set -euo pipefail

VERSION="${1#v}"
shift

mvn -B -ntp org.codehaus.mojo:versions-maven-plugin:2.21.0:set -DnewVersion="${VERSION}" -DgenerateBackupPoms=false
mvn -B -ntp "$@" clean verify

IN_JAR=$(unzip -p target/keycloak-verify-email-code.jar io/skycloak/keycloak/verifyemailcode/version.properties)
if [[ "${IN_JAR}" != "version=${VERSION}" ]]; then
  echo "::error::Expected version=${VERSION} in the jar, got '${IN_JAR}'" >&2
  exit 1
fi
echo "The jar carries ${IN_JAR}"
