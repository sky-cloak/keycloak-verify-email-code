package io.skycloak.keycloak.verifyemailcode;

import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.keycloak.email.EmailException;
import org.keycloak.email.EmailTemplateProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

final class VerifyEmailCodeEmailTest {

    @Test
    @SuppressWarnings("unchecked")
    void sendsThemedEmailWithCodeRealmNameAndExpiration() throws Exception {
        String[] capturedSubject = new String[1];
        String[] capturedTemplate = new String[1];
        Map<String, Object>[] capturedAttrs = new Map[1];
        boolean[] authSessionSet = {false};

        EmailTemplateProvider emailProvider = (EmailTemplateProvider) Proxy.newProxyInstance(
                EmailTemplateProvider.class.getClassLoader(),
                new Class<?>[] {EmailTemplateProvider.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "setRealm", "setUser" -> proxy;
                    case "setAuthenticationSession" -> {
                        authSessionSet[0] = args[0] != null;
                        yield proxy;
                    }
                    case "send" -> {
                        capturedSubject[0] = (String) args[0];
                        capturedTemplate[0] = (String) args[1];
                        capturedAttrs[0] = new HashMap<>((Map<String, Object>) args[2]);
                        yield null;
                    }
                    case "close" -> null;
                    default -> throw new UnsupportedOperationException(method.getName());
                });

        KeycloakSession session = proxy(KeycloakSession.class, (proxy, method, args) -> {
            if ("getProvider".equals(method.getName()) && args[0] == EmailTemplateProvider.class) {
                return emailProvider;
            }
            throw new UnsupportedOperationException(method.getName());
        });
        RealmModel realm = proxy(RealmModel.class, (proxy, method, args) -> switch (method.getName()) {
            case "getDisplayName" -> "Example Realm";
            case "getName" -> "example";
            default -> throw new UnsupportedOperationException(method.getName());
        });
        UserModel user = proxy(UserModel.class, (proxy, method, args) -> {
            if ("getEmail".equals(method.getName())) {
                return "alice@example.test";
            }
            throw new UnsupportedOperationException(method.getName());
        });
        AuthenticationSessionModel authSession = proxy(AuthenticationSessionModel.class, (proxy, method, args) -> null);

        VerifyEmailCodeSettings settings = new VerifyEmailCodeSettings(6, 600, 5, 60, 5);
        VerifyEmailCodeEmail.send(session, realm, user, authSession, "123456", settings);

        assertEquals(VerifyEmailCodeEmail.SUBJECT_KEY, capturedSubject[0]);
        assertEquals(VerifyEmailCodeEmail.TEMPLATE, capturedTemplate[0]);
        assertEquals("123456", capturedAttrs[0].get(VerifyEmailCodeEmail.ATTR_CODE));
        assertEquals("Example Realm", capturedAttrs[0].get(VerifyEmailCodeEmail.ATTR_REALM_NAME));
        assertEquals(10, ((MessageNumber) capturedAttrs[0].get(VerifyEmailCodeEmail.ATTR_EXPIRATION_MINUTES)).intValue());
        assertEquals(600, capturedAttrs[0].get(VerifyEmailCodeEmail.ATTR_CODE_TTL_SECONDS));
        assertEquals(true, authSessionSet[0]);
    }

    @Test
    void roundsExpirationMinutesUpAndFallsBackToRealmName() {
        assertEquals(1, VerifyEmailCodeEmail.expirationMinutes(30).intValue());
        assertEquals(2, VerifyEmailCodeEmail.expirationMinutes(61).intValue());
        assertEquals(10, VerifyEmailCodeEmail.expirationMinutes(600).intValue());

        RealmModel realm = proxy(RealmModel.class, (proxy, method, args) -> switch (method.getName()) {
            case "getDisplayName" -> "   ";
            case "getName" -> "my-realm";
            default -> throw new UnsupportedOperationException(method.getName());
        });
        assertEquals("my-realm", VerifyEmailCodeEmail.realmDisplayName(realm));
    }

    @Test
    void throwsEmailExceptionWhenProviderMissing() {
        KeycloakSession session = proxy(KeycloakSession.class, (proxy, method, args) -> null);
        RealmModel realm = proxy(RealmModel.class, (proxy, method, args) -> "example");
        UserModel user = proxy(UserModel.class, (proxy, method, args) -> "alice@example.test");

        assertThrows(
                EmailException.class,
                () -> VerifyEmailCodeEmail.send(session, realm, user, null, "123456", VerifyEmailCodeSettings.defaults()));
    }

    @SuppressWarnings("unchecked")
    private static <T> T proxy(Class<T> type, java.lang.reflect.InvocationHandler handler) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, handler);
    }
}
