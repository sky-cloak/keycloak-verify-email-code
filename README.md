# Keycloak Verify Email by Code

![CI](https://github.com/sky-cloak/keycloak-verify-email-code/actions/workflows/ci.yml/badge.svg)
![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)
![Keycloak](https://img.shields.io/badge/Keycloak-26.2--26.8-blue.svg)

Email verification by code for Keycloak. Users prove they own their email address by typing a
short numeric code sent by email instead of clicking a verification link. One provider jar,
Apache 2.0, no external service required.

## What it does

This extension registers a Keycloak required action with ID `skycloak-verify-email-code`
(displayed as **Verify Email by Code (Skycloak)** in the admin console).

When a realm has **Verify email** enabled and an unverified user signs up or signs in:

1. Keycloak generates a numeric code with `SecureRandom` and emails it through the realm SMTP
   settings using themeable HTML and plain-text templates.
2. Only a salted hash of the code is kept in the authentication session; the plain code is never
   stored or logged.
3. The user types the code on the verification page. The extension compares it in constant time.
4. On a valid match, the code is consumed (single use), `emailVerified` is set to `true`, the
   required action is removed, and sign-in continues.

If the account has no email address, sign-in continues without sending a code or marking
the email as verified.

Additional protections:

- Codes expire after a configurable lifetime.
- After a configurable number of wrong attempts, the code is voided and the right code is refused
  until a new code is requested.
- Resending inside the cooldown window is refused and sends no email.
- A server-wide per-user hourly send cap (stored in Keycloak's single-use object store) prevents
  resetting the limit by starting a new sign-in session.

## Supported Keycloak versions

Keycloak **26.x** (Quarkus distribution). CI builds, runs unit tests, and runs end-to-end
integration tests against a real Keycloak with MailHog on:

- `26.2.5`
- `26.3.5`
- `26.4.7`
- `26.5.7`
- `26.6.4`
- `26.7.5`
- `26.8.2`

A scheduled daily CI run repeats the integration tests against `quay.io/keycloak/keycloak:latest`
to catch breaking changes in new Keycloak releases.

## Install

### Download the jar

1. Download `keycloak-verify-email-code.jar` from the
   [GitHub Releases page](https://github.com/sky-cloak/keycloak-verify-email-code/releases).
2. Copy it into Keycloak's `providers` directory and restart (or run `kc.sh build` when using
   an optimized image):

   ```bash
   cp keycloak-verify-email-code.jar /opt/keycloak/providers/
   ```

### Build from source

Requires Java 17 or newer (CI uses Java 21) and Maven 3.9+.

```bash
mvn clean verify
cp target/keycloak-verify-email-code.jar /opt/keycloak/providers/
```

To build against a specific Keycloak 26.x version:

```bash
mvn -Dkeycloak.version=26.8.2 clean verify
```

### Version

Keycloak logs the extension's version at startup: `keycloak-verify-email-code 0.1.3 initialized`.

- A released jar takes its version from the release tag: tag `v0.1.3` gives `0.1.3`, whatever
  version `pom.xml` holds. A release tag is `v` followed by three numbers.
- A build from source shows the version in `pom.xml`.

## Enable per realm

1. Configure realm SMTP under **Realm settings -> Email**.
2. Turn on **Verify email** under **Realm settings -> Login**.
3. Go to **Authentication -> Required actions**.
4. Enable **Verify Email by Code (Skycloak)** (`skycloak-verify-email-code`).
5. Disable the built-in **Verify Email** (`VERIFY_EMAIL`) required action so users are not
   prompted twice.
6. Move **Verify Email by Code (Skycloak)** above **Update Password** in the required actions
   list. Starting with Keycloak 26.7, the default registration flow defers password setup
   when **Verify email** is on. This order makes users verify their email before setting a password.

## Configuration

Settings are configured per realm in the admin console on **Authentication -> Required actions ->
Verify Email by Code (Skycloak)** (click the settings icon). Missing, blank, or invalid values
fall back to their defaults.

| Config key | Admin console label | Default | Notes |
|---|---|---|---|
| `code-length` | Code length | `6` | Number of digits per code; clamped to `4` to `10`. |
| `code-ttl-seconds` | Code lifetime (seconds) | `600` | How long each code stays valid (10 minutes default); minimum `1`. |
| `max-attempts` | Maximum wrong attempts | `5` | Wrong tries allowed before the code is voided; minimum `1`. |
| `resend-cooldown-seconds` | Resend cooldown (seconds) | `60` | Minimum wait between sends in the same sign-in session; `0` disables the cooldown. |
| `max-sends-per-hour` | Maximum sends per hour | `5` | Maximum codes sent per user per hour across all sign-in sessions; `0` disables the cap. |

## Theming

All templates and messages ship under `theme-resources/` in the jar, with English (`en`) and
French (`fr`) message bundles included. When a user's locale is French, both the verification page
and the email are rendered in French.

Custom realm themes can override any template:

- Login page template: `templates/skycloak-verify-email-code.ftl` (in your login theme)
- HTML email template: `templates/html/skycloak-verify-email-code-email.ftl` (in your email theme)
- Plain-text email template: `templates/text/skycloak-verify-email-code-email.ftl` (in your email theme)

All visible text comes from message keys in `messages/messages_en.properties` and
`messages/messages_fr.properties`:

- Page: `verifyEmailCodeTitle`, `verifyEmailCodeInstruction`, `verifyEmailCodeExpiryInfo`,
  `verifyEmailCodeLabel`, `verifyEmailCodeSubmit`, `verifyEmailCodeResend`
- Feedback: `verifyEmailCodeMissing`, `verifyEmailCodeInvalid`, `verifyEmailCodeExpired`,
  `verifyEmailCodeMaxAttempts`, `verifyEmailCodeAlreadyUsed`, `verifyEmailCodeCooldown`,
  `verifyEmailCodeSendCapReached`, `verifyEmailCodeSent`,
  `verifyEmailCodeEmailChanged`, `verifyEmailCodeSendFailed`
- Email: `verifyEmailCodeEmailSubject`, `verifyEmailCodeEmailGreeting`,
  `verifyEmailCodeEmailBody`, `verifyEmailCodeEmailExpiry`

Template attributes available to custom overrides:

- Login template: `email`, `codeLength`, `expirationMinutes`, `codeActive`
- Email templates: `code`, `realmName`, `expirationMinutes`, `codeTtlSeconds`

## Events

The extension reuses Keycloak's standard email verification event types so existing event
listeners and webhooks receive them:

| Event type | When emitted | Details |
|---|---|---|
| `SEND_VERIFY_EMAIL` | A verification code email is sent | `action=skycloak-verify-email-code`, `email` |
| `VERIFY_EMAIL` | The user enters the valid code and `emailVerified` becomes `true` | `action=skycloak-verify-email-code`, `email` |
| `VERIFY_EMAIL_ERROR` | A wrong code, expired code, limit hit, or send failure occurs | `action=skycloak-verify-email-code`, `reason`, `email` |

The verification code is never included in any event detail.

Possible `reason` values on `VERIFY_EMAIL_ERROR`:

- `invalid_code`
- `expired`
- `max_attempts`
- `already_used`
- `cooldown`
- `send_cap_reached`
- `missing_code`
- `email_changed`
- `send_failed`

## Integration tests

With Docker, `curl`, `jq`, `openssl`, and `perl` installed:

```bash
mvn -Dkeycloak.version=26.8.2 clean verify
ci/verify-email-code-test.sh 26.8.2
```

The script boots Keycloak with the built jar mounted and MailHog as the SMTP catcher, then checks
signup success (with PKCE exchange and event assertions), wrong code handling, maximum tries,
expiry and resend, cooldown, server-wide resend cap across sign-in sessions, and French locale
rendering.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
