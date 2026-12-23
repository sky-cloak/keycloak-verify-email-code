<#-- skycloak-verify-email-code themed email (HTML). Realms can override this in their own email theme. -->
<html>
<body style="font-family:sans-serif">
<p>${msg("verifyEmailCodeEmailGreeting")}</p>
<p>${msg("verifyEmailCodeEmailBody", realmName)}</p>
<p style="font-size:24px;font-weight:bold;letter-spacing:4px">${code}</p>
<p>${msg("verifyEmailCodeEmailExpiry", expirationMinutes)}</p>
</body>
</html>
