package io.skycloak.keycloak.verifyemailcode;

import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.keycloak.sessions.AuthenticationSessionModel;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

final class CodeChallengeSessionStoreTest {

    @Test
    void roundTripsChallengeThroughNotesWithoutPlainCode() {
        VerifyEmailCodeSettings settings = VerifyEmailCodeSettings.defaults();
        String plainCode = "908172";
        CodeChallenge issued = CodeChallenge.issue(plainCode, 1_700_000_000L, settings);

        Map<String, String> notes = CodeChallengeSessionStore.toNotes(issued);
        assertFalse(notes.values().contains(plainCode));
        assertEquals(Optional.of(issued), CodeChallengeSessionStore.fromNotes(notes));
    }

    @Test
    void missingOrCorruptNotesReturnEmpty() {
        assertTrue(CodeChallengeSessionStore.fromNotes(null).isEmpty());
        assertTrue(CodeChallengeSessionStore.fromNotes(Map.of()).isEmpty());

        Map<String, String> corrupt = new HashMap<>();
        corrupt.put(CodeChallengeSessionStore.NOTE_SALT, "0011");
        corrupt.put(CodeChallengeSessionStore.NOTE_HASH, "aabb");
        corrupt.put(CodeChallengeSessionStore.NOTE_ISSUED_AT, "bad");
        corrupt.put(CodeChallengeSessionStore.NOTE_EXPIRES_AT, "100");
        assertTrue(CodeChallengeSessionStore.fromNotes(corrupt).isEmpty());
    }

    @Test
    void savesLoadsAndClearsOnAuthenticationSession() {
        Map<String, String> backing = new HashMap<>();
        AuthenticationSessionModel session = fakeAuthSession(backing);
        VerifyEmailCodeSettings settings = VerifyEmailCodeSettings.defaults();
        String plainCode = "246810";
        CodeChallenge issued = CodeChallenge.issue(plainCode, 1_700_000_000L, settings);

        CodeChallengeSessionStore.save(session, issued);
        assertFalse(backing.containsValue(plainCode));
        assertEquals(Optional.of(issued), CodeChallengeSessionStore.load(session));

        CodeChallengeSessionStore.clear(session);
        assertTrue(backing.isEmpty());
        assertTrue(CodeChallengeSessionStore.load(session).isEmpty());
    }

    private static AuthenticationSessionModel fakeAuthSession(Map<String, String> notes) {
        return (AuthenticationSessionModel) Proxy.newProxyInstance(
                AuthenticationSessionModel.class.getClassLoader(),
                new Class<?>[] {AuthenticationSessionModel.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getAuthNote" -> notes.get((String) args[0]);
                    case "setAuthNote" -> {
                        notes.put((String) args[0], (String) args[1]);
                        yield null;
                    }
                    case "removeAuthNote" -> {
                        notes.remove((String) args[0]);
                        yield null;
                    }
                    default -> throw new UnsupportedOperationException(method.getName());
                });
    }
}
