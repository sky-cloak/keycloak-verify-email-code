package io.skycloak.keycloak.verifyemailcode;

import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

import org.keycloak.email.EmailException;
import org.keycloak.email.EmailTemplateProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * Sends the verification code email through Keycloak's {@link EmailTemplateProvider} using
 * themeable HTML and plain-text templates so custom realm themes can override them.
 * The plain code is passed only to the mail template and is never logged.
 */
final class VerifyEmailCodeEmail {

    static final String TEMPLATE = "skycloak-verify-email-code-email.ftl";
    static final String SUBJECT_KEY = "verifyEmailCodeEmailSubject";

    static final String ATTR_CODE = "code";
    static final String ATTR_REALM_NAME = "realmName";
    static final String ATTR_EXPIRATION_MINUTES = "expirationMinutes";
    static final String ATTR_CODE_TTL_SECONDS = "codeTtlSeconds";

    private VerifyEmailCodeEmail() {
    }

    static void send(
            KeycloakSession session,
            RealmModel realm,
            UserModel user,
            AuthenticationSessionModel authSession,
            String plainCode,
            VerifyEmailCodeSettings settings) throws EmailException {
        Objects.requireNonNull(session, "session");
        Objects.requireNonNull(realm, "realm");
        Objects.requireNonNull(user, "user");
        Objects.requireNonNull(plainCode, "plainCode");
        Objects.requireNonNull(settings, "settings");

        EmailTemplateProvider provider = session.getProvider(EmailTemplateProvider.class);
        if (provider == null) {
            throw new EmailException("EmailTemplateProvider is not available");
        }

        Map<String, Object> attrs = new HashMap<>();
        attrs.put(ATTR_CODE, plainCode);
        attrs.put(ATTR_REALM_NAME, realmDisplayName(realm));
        attrs.put(ATTR_EXPIRATION_MINUTES, expirationMinutes(settings.codeTtlSeconds()));
        attrs.put(ATTR_CODE_TTL_SECONDS, settings.codeTtlSeconds());

        provider.setRealm(realm)
                .setUser(user);
        if (authSession != null) {
            provider.setAuthenticationSession(authSession);
        }
        provider.send(SUBJECT_KEY, TEMPLATE, attrs);
    }

    static MessageNumber expirationMinutes(int codeTtlSeconds) {
        return new MessageNumber(Math.max(1, (codeTtlSeconds + 59) / 60));
    }

    static String realmDisplayName(RealmModel realm) {
        String displayName = realm.getDisplayName();
        if (displayName != null && !displayName.isBlank()) {
            return displayName;
        }
        return realm.getName();
    }
}
