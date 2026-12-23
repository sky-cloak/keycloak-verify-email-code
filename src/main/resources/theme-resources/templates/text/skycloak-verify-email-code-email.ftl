<#ftl output_format="plainText">
<#-- skycloak-verify-email-code themed email (plain text). Realms can override this in their own email theme. -->
${msg("verifyEmailCodeEmailGreeting")}

${msg("verifyEmailCodeEmailBody", realmName)}

${code}

${msg("verifyEmailCodeEmailExpiry", expirationMinutes)}
