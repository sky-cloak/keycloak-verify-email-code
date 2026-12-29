#!/usr/bin/env bash
#
# Integration tests for the skycloak-verify-email-code required action.
# Boots a real Keycloak container with the provider jar mounted and MailHog as the mail catcher,
# then exercises:
#   1. Signup success (with PKCE exchange, emailVerified=true, and events check)
#   2. Wrong code (error message, event reason, subsequent valid code succeeds)
#   3. Maximum tries (code voided after limit, right code refused afterwards)
#   4. Expiry (expired code refused, resend issues a working code)
#   5. Cooldown (resend inside cooldown refused with no email sent)
#   6. Resend cap (server-wide per-user hourly cap enforced across new sign-in sessions)
#   7. French locale (login page and email rendered in French, code verified)
#   8. Startup version (one INFO log line with the extension name and the built jar's version)
#
# Usage: ci/verify-email-code-test.sh [keycloak-version]   (default: 26.8.2)
# Env:   KC_PORT overrides the host port mapped to Keycloak 8080 (default: 28140).
#
set -euo pipefail

KC_VERSION="${1:-26.8.2}"
IMAGE="quay.io/keycloak/keycloak:${KC_VERSION}"
JAR="$(pwd)/target/keycloak-verify-email-code.jar"
PORT="${KC_PORT:-28140}"
BASE="http://localhost:${PORT}"
REALM="vectest"
CLIENT="vectest-app"
CB="http://localhost/cb"

SUFFIX="$$-$(date +%s)"
KC_NAME="kc-vec-${SUFFIX}"
MAIL_NAME="kc-vec-mail-${SUFFIX}"
NET_NAME="kc-vec-net-${SUFFIX}"
MAIL_HTTP_PORT=$((PORT + 1))
WORK="$(mktemp -d)"

[[ -f "${JAR}" ]] || { echo "ERROR: ${JAR} missing - run mvn -Dkeycloak.version=${KC_VERSION} package" >&2; exit 1; }

# Keep session URLs, cookie values and form data out of the failure report.
diagnostics() {
  if [[ -s "${LAST_HDR:-}" ]]; then
    echo ">> Response headers"
    perl -ne '
      s/\r//g;
      if (/^HTTP\/|^(?:content-type|content-length|cache-control|date):/i) { print }
      elsif (/^location:/i) { s/\?.*/?[redacted]/; print }
      elsif (/^([^:]+):/) { print "$1: [redacted]\n" }
    ' "${LAST_HDR}"
  fi
  if [[ -s "${LAST_BODY:-}" ]]; then
    echo ">> Page preview"
    perl -0777 -ne '
      s{<(script|style)\b.*?</\1>}{}gis;
      s{<form\b[^>]*\bid="([\w-]+)"[^>]*>}{ Form: $1 }gi;
      s/<[^>]+>/ /g;
      s/\s+/ /g;
      s/\b\d{4,10}\b/[redacted]/g;
      print substr($_, 0, 1200), "\n";
    ' "${LAST_BODY}"
  fi
  echo ">> Keycloak log"
  docker logs "${KC_NAME}" 2>&1 | sed -E '/\bpassword\b|secret|token|authorization:|cookie|credential|code=|session_code/Id'
}

ALL_TESTS=(
  "Signup success"
  "Wrong code"
  "Maximum tries"
  "Expiry"
  "Resend cooldown"
  "Resend cap across sign-in sessions"
  "French locale"
  "Startup version"
)
CURRENT_TEST=""
PASSED_TESTS=()

print_summary() {
  local test_name status passed
  echo
  echo "=== SUMMARY (Keycloak ${KC_VERSION}) ==="
  for test_name in "${ALL_TESTS[@]}"; do
    status="NOT RUN"
    if [[ "${test_name}" == "${CURRENT_TEST}" ]]; then
      status="FAIL"
    else
      for passed in "${PASSED_TESTS[@]+"${PASSED_TESTS[@]}"}"; do
        if [[ "${passed}" == "${test_name}" ]]; then
          status="PASS"
          break
        fi
      done
    fi
    echo "${status}: ${test_name}"
  done
}

cleanup() {
  local rc=$?
  if (( rc != 0 )); then
    if [[ -n "${CURRENT_TEST:-}" ]]; then
      echo "FAIL: ${CURRENT_TEST}" >&2
    fi
    print_summary >&2 || true
    diagnostics >&2 || true
  fi
  docker rm -f "${KC_NAME}" >/dev/null 2>&1 || true
  docker rm -f "${MAIL_NAME}" >/dev/null 2>&1 || true
  docker network rm "${NET_NAME}" >/dev/null 2>&1 || true
  rm -rf "${WORK}" 2>/dev/null || true
}
trap cleanup EXIT

kcadm() { docker exec "${KC_NAME}" /opt/keycloak/bin/kcadm.sh "$@"; }

mh_clear() {
  curl -fsS -X DELETE "http://localhost:${MAIL_HTTP_PORT}/api/v1/messages" >/dev/null 2>&1 || true
}

mh_count() {
  curl -fsS "http://localhost:${MAIL_HTTP_PORT}/api/v2/messages" 2>/dev/null | jq -r '.total // 0'
}

# Wait until MailHog holds at least (expected) messages, then return 0.
mh_wait_count() {
  local expected="$1" count=0
  for _ in $(seq 1 30); do
    count=$(mh_count)
    if [[ "${count}" -ge "${expected}" ]]; then
      return 0
    fi
    sleep 1
  done
  echo "FAIL: timed out waiting for MailHog count >= ${expected} (got ${count})" >&2
  return 1
}

# Return the decoded text of the newest MailHog message (subject, headers, and all MIME parts).
mh_latest_message() {
  curl -fsS "http://localhost:${MAIL_HTTP_PORT}/api/v2/messages" | perl -MJSON::PP -MMIME::Base64 -MMIME::QuotedPrint -0777 -ne '
    my $data = decode_json($_);
    my $items = $data->{items} // [];
    exit 1 unless @$items;
    my $m = $items->[0];
    my @out;
    my $headers = $m->{Content}{Headers} // {};
    for my $k (qw(Subject Content-Type)) {
      my $vals = $headers->{$k} // [];
      for my $v (@$vals) {
        $v =~ s/=\?([^?]+)\?([Bb])\?([^?]+)\?=/decode_base64($3)/ge;
        $v =~ s/=\?([^?]+)\?([Qq])\?([^?]+)\?=/do { my $s=$3; $s=~s|_| |g; decode_qp($s) }/ge;
        push @out, "$k: $v";
      }
    }
    my $collect;
    $collect = sub {
      my ($node) = @_;
      return unless ref($node) eq "HASH";
      my $nh = $node->{Headers} // {};
      my $cte = lc(($nh->{"Content-Transfer-Encoding"}[0] // ""));
      my $body = $node->{Body} // "";
      if ($body ne "") {
        if ($cte =~ /base64/) {
          $body = decode_base64($body);
        } elsif ($cte =~ /quoted-printable/) {
          $body = decode_qp($body);
        }
        push @out, $body;
      }
      my $mime = $node->{MIME};
      if (ref($mime) eq "HASH" && ref($mime->{Parts}) eq "ARRAY") {
        $collect->($_) for @{$mime->{Parts}};
      }
    };
    $collect->($m->{Content});
    print join("\n", @out), "\n";
  '
}

# Wait for the newest message containing a verification code of (digits) length.
mh_latest_code() {
  local expected_count="$1" digits="${2:-6}" msg code
  mh_wait_count "${expected_count}" || return 1
  msg=$(mh_latest_message) || return 1
  code=$(printf '%s\n' "${msg}" | perl -ne '
    # Strip HTML tags so CSS/numbers inside attributes are not matched.
    s/<[^>]+>/ /g;
    if (/(?<![0-9])([0-9]{'"${digits}"'})(?![0-9])/) {
      print "$1\n";
      exit 0;
    }
  ')
  [[ -n "${code}" ]] || {
    echo "FAIL: no ${digits}-digit code found in latest email" >&2
    return 1
  }
  printf '%s' "${code}"
}

b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }

gen_pkce() {
  VERIFIER=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')
  CHALLENGE=$(printf '%s' "${VERIFIER}" | openssl dgst -sha256 -binary | b64url)
}

# Extract the action URL of a form by its HTML id (or first form matching action substring).
extract_form_action() {
  local html="$1" form_id="$2"
  printf '%s' "${html}" | perl -0777 -ne '
    my $id = "'"${form_id}"'";
    if (m{<form\b[^>]*\bid="\Q$id\E"[^>]*\baction="([^"]+)"}) {
      my $u = $1; $u =~ s/&amp;/&/g; print $u; exit 0;
    }
    if (m{<form\b[^>]*\baction="([^"]+)"[^>]*\bid="\Q$id\E"}) {
      my $u = $1; $u =~ s/&amp;/&/g; print $u; exit 0;
    }
  '
}

extract_register_url() {
  local html="$1"
  printf '%s' "${html}" | perl -0777 -ne '
    if (m{href="([^"]*login-actions/registration[^"]*)"}) {
      my $u = $1; $u =~ s/&amp;/&/g; print $u; exit 0;
    }
  '
}

refresh_admin_token() {
  MTOK=$(curl -fsS \
    -d "grant_type=password" \
    -d "client_id=admin-cli" \
    -d "username=admin" \
    -d "password=admin" \
    "${BASE}/realms/master/protocol/openid-connect/token" | jq -r '.access_token // empty')
  [[ -n "${MTOK}" ]] || { echo "FAIL: could not fetch master admin token" >&2; exit 1; }
}

set_action_config() {
  local cfg_json="$1" current updated
  refresh_admin_token
  current=$(curl -fsS -H "Authorization: Bearer ${MTOK}" \
    "${BASE}/admin/realms/${REALM}/authentication/required-actions/skycloak-verify-email-code")
  updated=$(printf '%s' "${current}" | jq --argjson priority "${PASSWORD_PRIORITY}" --argjson cfg "${cfg_json}" \
    '.enabled = true | .defaultAction = false | .priority = ($priority - 1) | .config = $cfg')
  curl -fsS -o /dev/null -X PUT \
    -H "Authorization: Bearer ${MTOK}" \
    -H "Content-Type: application/json" \
    -d "${updated}" \
    "${BASE}/admin/realms/${REALM}/authentication/required-actions/skycloak-verify-email-code"
}

create_unverified_user() {
  local username="$1" email="$2" password="$3" locale="${4:-}"
  local payload
  if [[ -n "${locale}" ]]; then
    payload=$(jq -n \
      --arg u "${username}" --arg e "${email}" --arg p "${password}" --arg l "${locale}" \
      '{username:$u,email:$e,firstName:"Test",lastName:"User",enabled:true,emailVerified:false,
        attributes:{locale:[$l]},credentials:[{type:"password",value:$p,temporary:false}]}')
  else
    payload=$(jq -n \
      --arg u "${username}" --arg e "${email}" --arg p "${password}" \
      '{username:$u,email:$e,firstName:"Test",lastName:"User",enabled:true,emailVerified:false,
        credentials:[{type:"password",value:$p,temporary:false}]}')
  fi
  refresh_admin_token
  curl -fsS -o /dev/null -X POST \
    -H "Authorization: Bearer ${MTOK}" \
    -H "Content-Type: application/json" \
    -d "${payload}" \
    "${BASE}/admin/realms/${REALM}/users"
}

get_user_verified() {
  local username="$1"
  refresh_admin_token
  curl -fsS -H "Authorization: Bearer ${MTOK}" \
    "${BASE}/admin/realms/${REALM}/users?username=${username}&exact=true" | jq -r '.[0].emailVerified'
}

fetch_events() {
  refresh_admin_token
  curl -fsS -H "Authorization: Bearer ${MTOK}" \
    "${BASE}/admin/realms/${REALM}/events?max=100"
}

# Start an OIDC authorization code + PKCE request and sign in as an existing user.
# Writes the resulting challenge page HTML to LAST_BODY and headers to LAST_HDR.
LAST_BODY="${WORK}/last_body.html"
LAST_HDR="${WORK}/last_hdr.txt"
LAST_CODE=""

start_auth_url() {
  local state="$1" extra="${2:-}"
  printf '%s/realms/%s/protocol/openid-connect/auth?client_id=%s&response_type=code&scope=openid%%20email&redirect_uri=%s&state=%s&code_challenge=%s&code_challenge_method=S256%s' \
    "${BASE}" "${REALM}" "${CLIENT}" "${CB}" "${state}" "${CHALLENGE}" "${extra}"
}

login_to_code_page() {
  local jar="$1" username="$2" password="$3" state="$4" extra="${5:-}"
  local action
  gen_pkce
  curl --fail-with-body -sS -D "${LAST_HDR}" -o "${LAST_BODY}" -L -c "${jar}" -b "${jar}" "$(start_auth_url "${state}" "${extra}")"
  action=$(extract_form_action "$(cat "${LAST_BODY}")" "kc-form-login")
  [[ -n "${action}" ]] || { echo "FAIL: login form not found" >&2; return 1; }
  : > "${LAST_HDR}"
  curl -sS -c "${jar}" -b "${jar}" -D "${LAST_HDR}" -o "${LAST_BODY}" -L --max-redirs 5 \
    --data-urlencode "username=${username}" \
    --data-urlencode "password=${password}" \
    "${action}"
}

submit_verify_form() {
  local jar="$1" mode="$2" value="${3:-}"
  local action
  action=$(extract_form_action "$(cat "${LAST_BODY}")" "kc-verify-email-code-form")
  [[ -n "${action}" ]] || { echo "FAIL: verify-email-code form not found" >&2; return 1; }
  : > "${LAST_HDR}"
  LAST_CODE=""
  if [[ "${mode}" == "resend" ]]; then
    curl -sS -c "${jar}" -b "${jar}" -D "${LAST_HDR}" -o "${LAST_BODY}" \
      --data-urlencode "resend=true" \
      "${action}"
  else
    curl -sS -c "${jar}" -b "${jar}" -D "${LAST_HDR}" -o "${LAST_BODY}" \
      --data-urlencode "code=${value}" \
      "${action}"
  fi
  read_redirect_code
}

read_redirect_code() {
  LAST_CODE=$(grep -i '^location:' "${LAST_HDR}" | tr -d '\r' | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p' | head -1 || true)
}

exchange_code() {
  local code="$1" verifier="$2"
  curl -fsS -X POST "${BASE}/realms/${REALM}/protocol/openid-connect/token" \
    -d grant_type=authorization_code \
    -d client_id="${CLIENT}" \
    --data-urlencode "code=${code}" \
    --data-urlencode "redirect_uri=${CB}" \
    --data-urlencode "code_verifier=${verifier}"
}

other_code() {
  local real="$1"
  if [[ "${real}" == "000000" ]]; then
    printf '999999'
  else
    printf '000000'
  fi
}

echo ">> [${KC_VERSION}] network + MailHog"
docker network create "${NET_NAME}" >/dev/null
docker run -d --name "${MAIL_NAME}" --network "${NET_NAME}" -p "${MAIL_HTTP_PORT}:8025" mailhog/mailhog:latest >/dev/null
for _ in $(seq 1 20); do
  curl -fsS "http://localhost:${MAIL_HTTP_PORT}/api/v2/messages" >/dev/null 2>&1 && break
  sleep 1
done

echo ">> [${KC_VERSION}] starting Keycloak with provider mounted"
docker run -d --name "${KC_NAME}" --network "${NET_NAME}" -p "${PORT}:8080" \
  -e KEYCLOAK_ADMIN=admin -e KEYCLOAK_ADMIN_PASSWORD=admin \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  -v "${JAR}:/opt/keycloak/providers/keycloak-verify-email-code.jar:ro" \
  "${IMAGE}" start-dev >/dev/null

ready=""
for _ in $(seq 1 90); do
  if kcadm config credentials --server http://localhost:8080 --realm master --user admin --password admin >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 3
done
[[ -n "${ready}" ]] || { echo "FAIL: Keycloak ${KC_VERSION} did not become ready" >&2; exit 1; }
kcadm update realms/master -s sslRequired=NONE >/dev/null
refresh_admin_token

echo ">> [${KC_VERSION}] configuring realm ${REALM} (verifyEmail=true, SMTP, registration, locales, events)"
kcadm create realms -s realm="${REALM}" -s enabled=true -s sslRequired=NONE \
  -s verifyEmail=true -s registrationAllowed=true \
  -s internationalizationEnabled=true -s defaultLocale=en -s 'supportedLocales=["en","fr"]' \
  -s eventsEnabled=true -s 'eventsListeners=["jboss-logging"]' >/dev/null

kcadm update realms/"${REALM}" \
  -s 'smtpServer.host='"${MAIL_NAME}" -s 'smtpServer.port=1025' \
  -s 'smtpServer.from=noreply@example.test' -s 'smtpServer.fromDisplayName=Keycloak Test' \
  -s 'smtpServer.auth=false' -s 'smtpServer.ssl=false' -s 'smtpServer.starttls=false' >/dev/null

kcadm create clients -r "${REALM}" -s clientId="${CLIENT}" -s enabled=true \
  -s publicClient=true -s standardFlowEnabled=true \
  -s 'redirectUris=["http://localhost/cb"]' -s 'webOrigins=["*"]' >/dev/null

# Register the custom required action in the realm when not yet registered, then verify its id and display name.
ACTION_ID="skycloak-verify-email-code"
EXPECTED_NAME="Verify Email by Code (Skycloak)"
ACTION_JSON=$(curl -sS -w '\n%{http_code}' -H "Authorization: Bearer ${MTOK}" \
  "${BASE}/admin/realms/${REALM}/authentication/required-actions/${ACTION_ID}")
ACTION_HTTP=$(printf '%s' "${ACTION_JSON}" | tail -n1)
ACTION_BODY=$(printf '%s' "${ACTION_JSON}" | sed '$d')
if [[ "${ACTION_HTTP}" == "404" ]]; then
  UNREG_JSON=$(curl -fsS -H "Authorization: Bearer ${MTOK}" \
    "${BASE}/admin/realms/${REALM}/authentication/unregistered-required-actions")
  UNREG_ENTRY=$(printf '%s' "${UNREG_JSON}" | jq -c --arg id "${ACTION_ID}" 'map(select(.providerId == $id)) | first // empty')
  [[ -n "${UNREG_ENTRY}" ]] || {
    echo "FAIL: required action '${ACTION_ID}' not found in unregistered-required-actions: ${UNREG_JSON}" >&2
    exit 1
  }
  curl -fsS -o /dev/null -X POST \
    -H "Authorization: Bearer ${MTOK}" \
    -H "Content-Type: application/json" \
    -d "${UNREG_ENTRY}" \
    "${BASE}/admin/realms/${REALM}/authentication/register-required-action"
  ACTION_BODY=$(curl -fsS -H "Authorization: Bearer ${MTOK}" \
    "${BASE}/admin/realms/${REALM}/authentication/required-actions/${ACTION_ID}")
elif [[ "${ACTION_HTTP}" != "200" ]]; then
  echo "FAIL: unexpected HTTP ${ACTION_HTTP} fetching required action '${ACTION_ID}': ${ACTION_BODY}" >&2
  exit 1
fi
ACTION_NAME=$(printf '%s' "${ACTION_BODY}" | jq -r '.name // empty')
[[ "${ACTION_NAME}" == "${EXPECTED_NAME}" ]] || {
  echo "FAIL: expected required action name '${EXPECTED_NAME}', got '${ACTION_NAME}'" >&2
  exit 1
}

# Disable built-in Verify Email so users are prompted only once by our action.
BUILTIN_VE=$(curl -fsS -H "Authorization: Bearer ${MTOK}" \
  "${BASE}/admin/realms/${REALM}/authentication/required-actions/VERIFY_EMAIL")
BUILTIN_VE_OFF=$(printf '%s' "${BUILTIN_VE}" | jq '.enabled = false | .defaultAction = false')
curl -fsS -o /dev/null -X PUT \
  -H "Authorization: Bearer ${MTOK}" \
  -H "Content-Type: application/json" \
  -d "${BUILTIN_VE_OFF}" \
  "${BASE}/admin/realms/${REALM}/authentication/required-actions/VERIFY_EMAIL"

# Keycloak 26.7+ queues Update Password at signup. Verify email first.
PASSWORD_PRIORITY=$(curl -fsS -H "Authorization: Bearer ${MTOK}" \
  "${BASE}/admin/realms/${REALM}/authentication/required-actions/UPDATE_PASSWORD" | jq -er '.priority')

begin_test() {
  CURRENT_TEST="$1"
  echo
  echo "=== TEST $(( ${#PASSED_TESTS[@]} + 1 ))/${#ALL_TESTS[@]}: ${CURRENT_TEST} ==="
}
pass_test() {
  echo "PASS: ${CURRENT_TEST}"
  PASSED_TESTS+=("${CURRENT_TEST}")
  CURRENT_TEST=""
}
pass() { echo "   PASS: $*"; }
fail() { echo "   FAIL: $*" >&2; exit 1; }

# ---------------------------------------------------------------------------
# TEST 1: Signup success (default settings)
# ---------------------------------------------------------------------------
begin_test "Signup success"
set_action_config '{"code-length":"6","code-ttl-seconds":"600","max-attempts":"5","resend-cooldown-seconds":"60","max-sends-per-hour":"5"}'
mh_clear
gen_pkce
curl --fail-with-body -sS -D "${LAST_HDR}" -o "${LAST_BODY}" -L -c "${WORK}/j1" -b "${WORK}/j1" "$(start_auth_url "s1")"
REG_URL=$(extract_register_url "$(cat "${LAST_BODY}")")
[[ -n "${REG_URL}" ]] || fail "registration link missing on login page"
[[ "${REG_URL}" == http* ]] || REG_URL="${BASE}${REG_URL}"
curl --fail-with-body -sS -D "${LAST_HDR}" -o "${LAST_BODY}" -L -c "${WORK}/j1" -b "${WORK}/j1" "${REG_URL}"
REG_ACTION=$(extract_form_action "$(cat "${LAST_BODY}")" "kc-register-form")
[[ -n "${REG_ACTION}" ]] || fail "registration form not found"
SIGNUP_PASSWORD=$(openssl rand -hex 20)
PASSWORD_FIELDS=()
if grep -q 'name="password"' "${LAST_BODY}"; then
  PASSWORD_FIELDS=(--data-urlencode "password=${SIGNUP_PASSWORD}" --data-urlencode "password-confirm=${SIGNUP_PASSWORD}")
fi
curl -sS -c "${WORK}/j1" -b "${WORK}/j1" -D "${LAST_HDR}" -o "${LAST_BODY}" -L --max-redirs 5 \
  --data-urlencode "firstName=Alice" \
  --data-urlencode "lastName=Signup" \
  --data-urlencode "email=alice-signup@example.test" \
  --data-urlencode "username=alice-signup" \
  "${PASSWORD_FIELDS[@]}" \
  "${REG_ACTION}"

if grep -q 'kc-verify-email-code-form' "${LAST_BODY}"; then
  pass "verify-email-code page shown after signup"
else
  fail "verify-email-code page not shown after signup"
fi
grep -q 'The code expires in 10 minutes.' "${LAST_BODY}" \
  && pass "code page shows the expiry in minutes" || fail "expiry text missing on code page"

CODE1=$(mh_latest_code 1 6)
printf '%s\n' "$(mh_latest_message)" | grep -q 'This code expires in 10 minutes and' \
  && pass "email shows the expiry in minutes" || fail "expiry text missing in email"
submit_verify_form "${WORK}/j1" "code" "${CODE1}"
if (( ${#PASSWORD_FIELDS[@]} == 0 )); then
  PASSWORD_ACTION=$(extract_form_action "$(cat "${LAST_BODY}")" "kc-passwd-update-form")
  [[ -n "${PASSWORD_ACTION}" ]] || fail "password setup missing after email verification"
  curl -sS -c "${WORK}/j1" -b "${WORK}/j1" -D "${LAST_HDR}" -o "${LAST_BODY}" \
    --data-urlencode "password-new=${SIGNUP_PASSWORD}" \
    --data-urlencode "password-confirm=${SIGNUP_PASSWORD}" \
    "${PASSWORD_ACTION}"
  read_redirect_code
fi
if [[ -n "${LAST_CODE}" ]]; then
  TOK=$(exchange_code "${LAST_CODE}" "${VERIFIER}")
  echo "${TOK}" | jq -e '.access_token' >/dev/null && pass "signup code exchanged for access_token" || fail "no access_token after signup"
else
  fail "no authorization code redirect after submitting valid signup code"
fi

[[ "$(get_user_verified "alice-signup")" == "true" ]] && pass "alice-signup emailVerified=true" || fail "alice-signup emailVerified not true"

EV1=$(fetch_events)
echo "${EV1}" | jq -e '.[] | select(.type=="SEND_VERIFY_EMAIL" and .details.action=="skycloak-verify-email-code")' >/dev/null \
  && pass "SEND_VERIFY_EMAIL event recorded with action detail" || fail "missing SEND_VERIFY_EMAIL event"
echo "${EV1}" | jq -e '.[] | select(.type=="VERIFY_EMAIL" and .details.action=="skycloak-verify-email-code")' >/dev/null \
  && pass "VERIFY_EMAIL event recorded with action detail" || fail "missing VERIFY_EMAIL event"
echo "${EV1}" | grep -q "${CODE1}" && fail "plain verification code leaked into events!" || pass "plain code absent from events"
pass_test

# ---------------------------------------------------------------------------
# TEST 2: Wrong code
# ---------------------------------------------------------------------------
begin_test "Wrong code"
set_action_config '{"code-length":"6","code-ttl-seconds":"600","max-attempts":"5","resend-cooldown-seconds":"0","max-sends-per-hour":"20"}'
create_unverified_user "wrong-user" "wrong-user@example.test" "TestPassword123!"
mh_clear
login_to_code_page "${WORK}/j2" "wrong-user" "TestPassword123!" "s2"
CODE2=$(mh_latest_code 1 6)
BAD2=$(other_code "${CODE2}")

submit_verify_form "${WORK}/j2" "code" "${BAD2}"
[[ -z "${LAST_CODE}" ]] && grep -q 'That code is not valid.' "${LAST_BODY}" \
  && pass "wrong code rejected with message" || fail "wrong code was not rejected as expected"
[[ "$(get_user_verified "wrong-user")" == "false" ]] \
  && pass "wrong-user still emailVerified=false" || fail "wrong-user became verified on wrong code"

EV2=$(fetch_events)
echo "${EV2}" | jq -e '.[] | select(.type=="VERIFY_EMAIL_ERROR" and .details.action=="skycloak-verify-email-code" and .details.reason=="invalid_code")' >/dev/null \
  && pass "VERIFY_EMAIL_ERROR(invalid_code) recorded" || fail "missing VERIFY_EMAIL_ERROR(invalid_code)"
echo "${EV2}" | grep -q "${CODE2}" && fail "plain verification code leaked into events!" || pass "plain code absent from events"

submit_verify_form "${WORK}/j2" "code" "${CODE2}"
[[ -n "${LAST_CODE}" ]] && [[ "$(get_user_verified "wrong-user")" == "true" ]] \
  && pass "valid code accepted after wrong attempt" || fail "valid code failed after wrong attempt"
pass_test

# ---------------------------------------------------------------------------
# TEST 3: Maximum tries
# ---------------------------------------------------------------------------
begin_test "Maximum tries"
set_action_config '{"code-length":"6","code-ttl-seconds":"600","max-attempts":"3","resend-cooldown-seconds":"0","max-sends-per-hour":"20"}'
create_unverified_user "maxtries-user" "maxtries-user@example.test" "TestPassword123!"
mh_clear
login_to_code_page "${WORK}/j3" "maxtries-user" "TestPassword123!" "s3"
CODE3=$(mh_latest_code 1 6)
BAD3=$(other_code "${CODE3}")

submit_verify_form "${WORK}/j3" "code" "${BAD3}"
submit_verify_form "${WORK}/j3" "code" "${BAD3}"
submit_verify_form "${WORK}/j3" "code" "${BAD3}"
[[ -z "${LAST_CODE}" ]] && grep -q 'Too many incorrect attempts.' "${LAST_BODY}" \
  && pass "3rd wrong try voids the code" || fail "expected max-attempts message on 3rd wrong try"

submit_verify_form "${WORK}/j3" "code" "${CODE3}"
[[ -z "${LAST_CODE}" ]] && grep -q 'Too many incorrect attempts.' "${LAST_BODY}" \
  && pass "right code refused after max tries" || fail "right code was accepted after max tries!"
[[ "$(get_user_verified "maxtries-user")" == "false" ]] \
  && pass "maxtries-user remains unverified" || fail "maxtries-user became verified"

EV3=$(fetch_events)
echo "${EV3}" | jq -e '.[] | select(.type=="VERIFY_EMAIL_ERROR" and .details.action=="skycloak-verify-email-code" and .details.reason=="max_attempts")' >/dev/null \
  && pass "VERIFY_EMAIL_ERROR(max_attempts) recorded" || fail "missing VERIFY_EMAIL_ERROR(max_attempts)"
pass_test

# ---------------------------------------------------------------------------
# TEST 4: Expiry
# ---------------------------------------------------------------------------
begin_test "Expiry"
set_action_config '{"code-length":"6","code-ttl-seconds":"2","max-attempts":"5","resend-cooldown-seconds":"0","max-sends-per-hour":"20"}'
create_unverified_user "expiry-user" "expiry-user@example.test" "TestPassword123!"
mh_clear
login_to_code_page "${WORK}/j4" "expiry-user" "TestPassword123!" "s4"
CODE4A=$(mh_latest_code 1 6)
grep -q 'The code expires in 1 minute\.' "${LAST_BODY}" \
  && pass "code page shows a single minute" || fail "singular expiry text missing on code page"
printf '%s\n' "$(mh_latest_message)" | grep -q 'This code expires in 1 minute and' \
  && pass "email shows a single minute" || fail "singular expiry text missing in email"
sleep 4

submit_verify_form "${WORK}/j4" "code" "${CODE4A}"
[[ -z "${LAST_CODE}" ]] && grep -q 'That code has expired.' "${LAST_BODY}" \
  && pass "expired code refused with message" || fail "expired code not refused as expected"
grep -q 'name="resend"' "${LAST_BODY}" \
  && pass "resend button available on expired code page" || fail "resend button missing after expiry"

EV4=$(fetch_events)
echo "${EV4}" | jq -e '.[] | select(.type=="VERIFY_EMAIL_ERROR" and .details.action=="skycloak-verify-email-code" and .details.reason=="expired")' >/dev/null \
  && pass "VERIFY_EMAIL_ERROR(expired) recorded" || fail "missing VERIFY_EMAIL_ERROR(expired)"

set_action_config '{"code-length":"6","code-ttl-seconds":"600","max-attempts":"5","resend-cooldown-seconds":"0","max-sends-per-hour":"20"}'
submit_verify_form "${WORK}/j4" "resend"
CODE4B=$(mh_latest_code 2 6)
submit_verify_form "${WORK}/j4" "code" "${CODE4B}"
[[ -n "${LAST_CODE}" ]] && [[ "$(get_user_verified "expiry-user")" == "true" ]] \
  && pass "resent code after expiry verifies user" || fail "resent code after expiry failed"
pass_test

# ---------------------------------------------------------------------------
# TEST 5: Cooldown
# ---------------------------------------------------------------------------
begin_test "Resend cooldown"
set_action_config '{"code-length":"6","code-ttl-seconds":"600","max-attempts":"5","resend-cooldown-seconds":"30","max-sends-per-hour":"20"}'
create_unverified_user "cooldown-user" "cooldown-user@example.test" "TestPassword123!"
mh_clear
login_to_code_page "${WORK}/j5" "cooldown-user" "TestPassword123!" "s5"
mh_wait_count 1

submit_verify_form "${WORK}/j5" "resend"
sleep 1
COUNT5=$(mh_count)
grep -q 'seconds before requesting another code.' "${LAST_BODY}" \
  && pass "cooldown message shown on early resend" || fail "cooldown message missing on early resend"
[[ "${COUNT5}" -eq 1 ]] \
  && pass "no email sent during cooldown (count=${COUNT5})" || fail "expected 1 email during cooldown, got ${COUNT5}"

EV5=$(fetch_events)
echo "${EV5}" | jq -e '.[] | select(.type=="VERIFY_EMAIL_ERROR" and .details.action=="skycloak-verify-email-code" and .details.reason=="cooldown")' >/dev/null \
  && pass "VERIFY_EMAIL_ERROR(cooldown) recorded" || fail "missing VERIFY_EMAIL_ERROR(cooldown)"
pass_test

# ---------------------------------------------------------------------------
# TEST 6: Resend cap (server-wide per user per hour)
# ---------------------------------------------------------------------------
begin_test "Resend cap across sign-in sessions"
set_action_config '{"code-length":"6","code-ttl-seconds":"600","max-attempts":"5","resend-cooldown-seconds":"0","max-sends-per-hour":"2"}'
create_unverified_user "cap-user" "cap-user@example.test" "TestPassword123!"
mh_clear
login_to_code_page "${WORK}/j6a" "cap-user" "TestPassword123!" "s6a"
mh_wait_count 1
submit_verify_form "${WORK}/j6a" "resend"
mh_wait_count 2

submit_verify_form "${WORK}/j6a" "resend"
sleep 1
grep -q 'Too many codes were sent recently.' "${LAST_BODY}" \
  && pass "cap message shown on 3rd send in same session" || fail "cap message missing in same session"
[[ "$(mh_count)" -eq 2 ]] \
  && pass "no 3rd email sent in same session" || fail "3rd email was sent despite hourly cap"

# Start a completely fresh sign-in session for the same user.
login_to_code_page "${WORK}/j6b" "cap-user" "TestPassword123!" "s6b"
sleep 1
grep -q 'Too many codes were sent recently.' "${LAST_BODY}" \
  && pass "cap persists in a new sign-in session" || fail "cap did not persist across sign-in sessions"
[[ "$(mh_count)" -eq 2 ]] \
  && pass "no email sent in new sign-in session past cap" || fail "email sent in new session past cap"

EV6=$(fetch_events)
echo "${EV6}" | jq -e '.[] | select(.type=="VERIFY_EMAIL_ERROR" and .details.action=="skycloak-verify-email-code" and .details.reason=="send_cap_reached")' >/dev/null \
  && pass "VERIFY_EMAIL_ERROR(send_cap_reached) recorded" || fail "missing VERIFY_EMAIL_ERROR(send_cap_reached)"
pass_test

# ---------------------------------------------------------------------------
# TEST 7: French locale
# ---------------------------------------------------------------------------
begin_test "French locale"
set_action_config '{"code-length":"6","code-ttl-seconds":"600","max-attempts":"5","resend-cooldown-seconds":"0","max-sends-per-hour":"20"}'
create_unverified_user "french-user" "french-user@example.test" "TestPassword123!" "fr"
mh_clear
login_to_code_page "${WORK}/j7" "french-user" "TestPassword123!" "s7" "&ui_locales=fr"

grep -q 'Vérifiez votre adresse e-mail' "${LAST_BODY}" \
  && pass "login page title rendered in French" || fail "French title missing on login page"
grep -q 'Code de vérification' "${LAST_BODY}" \
  && pass "code label rendered in French" || fail "French label missing on login page"
grep -q 'Le code expire dans 10 minutes\.' "${LAST_BODY}" \
  && pass "expiry rendered in French" || fail "French expiry text missing on login page"

mh_wait_count 1
FR_MSG=$(mh_latest_message)
printf '%s\n' "${FR_MSG}" | grep -q 'Votre code de vérification' \
  && pass "email subject rendered in French" || fail "French email subject missing"
printf '%s\n' "${FR_MSG}" | grep -q 'Bonjour' \
  && pass "email body rendered in French" || fail "French email body missing"
printf '%s\n' "${FR_MSG}" | grep -q 'Ce code expire dans 10 minutes et' \
  && pass "email expiry rendered in French" || fail "French email expiry text missing"

CODE7=$(mh_latest_code 1 6)
submit_verify_form "${WORK}/j7" "code" "${CODE7}"
[[ -n "${LAST_CODE}" ]] && [[ "$(get_user_verified "french-user")" == "true" ]] \
  && pass "French flow verified email successfully" || fail "French flow failed verification"
pass_test

# ---------------------------------------------------------------------------
# TEST 8: Startup version
# ---------------------------------------------------------------------------
begin_test "Startup version"
POM_VERSION=$(perl -0777 -ne 'print $1 if m{<artifactId>keycloak-verify-email-code</artifactId>\s*<version>([^<]+)</version>}' pom.xml)
[[ -n "${POM_VERSION}" ]] || fail "no extension version found in pom.xml"
# Holds one version per startup line, so a missing or repeated line fails too.
LOGGED_VERSION=$(docker logs "${KC_NAME}" 2>&1 \
  | sed -n 's/^.* INFO .* keycloak-verify-email-code \([^ ]*\) initialized$/\1/p')
[[ "${LOGGED_VERSION}" == "${POM_VERSION}" ]] \
  && pass "one startup log line shows version ${POM_VERSION}" \
  || fail "expected one startup log line with version ${POM_VERSION}, got '${LOGGED_VERSION}'"
pass_test

print_summary
echo ">> ALL ${#PASSED_TESTS[@]} VERIFY-EMAIL-CODE INTEGRATION TESTS PASSED on Keycloak ${KC_VERSION}"
