package io.skycloak.keycloak.verifyemailcode;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * Reads and writes a {@link CodeChallenge} in authentication session notes.
 * Only the salt, salted hash and metadata are persisted; no plain code note exists.
 */
public final class CodeChallengeSessionStore {

    public static final String NOTE_SALT = "skycloak-verify-email-code-salt";
    public static final String NOTE_HASH = "skycloak-verify-email-code-hash";
    public static final String NOTE_ISSUED_AT = "skycloak-verify-email-code-issued-at";
    public static final String NOTE_EXPIRES_AT = "skycloak-verify-email-code-expires-at";
    public static final String NOTE_ATTEMPTS = "skycloak-verify-email-code-attempts";
    public static final String NOTE_CONSUMED = "skycloak-verify-email-code-consumed";

    private static final List<String> ALL_NOTES = List.of(
            NOTE_SALT,
            NOTE_HASH,
            NOTE_ISSUED_AT,
            NOTE_EXPIRES_AT,
            NOTE_ATTEMPTS,
            NOTE_CONSUMED);

    private CodeChallengeSessionStore() {
    }

    public static List<String> noteKeys() {
        return ALL_NOTES;
    }

    public static Map<String, String> toNotes(CodeChallenge challenge) {
        Objects.requireNonNull(challenge, "challenge");
        Map<String, String> notes = new LinkedHashMap<>();
        notes.put(NOTE_SALT, challenge.salt());
        notes.put(NOTE_HASH, challenge.hash());
        notes.put(NOTE_ISSUED_AT, Long.toString(challenge.issuedAtEpochSeconds()));
        notes.put(NOTE_EXPIRES_AT, Long.toString(challenge.expiresAtEpochSeconds()));
        notes.put(NOTE_ATTEMPTS, Integer.toString(challenge.failedAttempts()));
        notes.put(NOTE_CONSUMED, Boolean.toString(challenge.consumed()));
        return notes;
    }

    public static Optional<CodeChallenge> fromNotes(Map<String, String> notes) {
        if (notes == null) {
            return Optional.empty();
        }
        String salt = notes.get(NOTE_SALT);
        String hash = notes.get(NOTE_HASH);
        String issuedAtRaw = notes.get(NOTE_ISSUED_AT);
        String expiresAtRaw = notes.get(NOTE_EXPIRES_AT);
        String attemptsRaw = notes.get(NOTE_ATTEMPTS);
        String consumedRaw = notes.get(NOTE_CONSUMED);
        if (salt == null || salt.isBlank()
                || hash == null || hash.isBlank()
                || issuedAtRaw == null || issuedAtRaw.isBlank()
                || expiresAtRaw == null || expiresAtRaw.isBlank()) {
            return Optional.empty();
        }
        try {
            long issuedAt = Long.parseLong(issuedAtRaw.trim());
            long expiresAt = Long.parseLong(expiresAtRaw.trim());
            int attempts = attemptsRaw == null || attemptsRaw.isBlank()
                    ? 0
                    : Math.max(0, Integer.parseInt(attemptsRaw.trim()));
            boolean consumed = Boolean.parseBoolean(consumedRaw);
            return Optional.of(new CodeChallenge(salt, hash, issuedAt, expiresAt, attempts, consumed));
        } catch (NumberFormatException e) {
            return Optional.empty();
        }
    }

    public static void save(AuthenticationSessionModel authSession, CodeChallenge challenge) {
        Objects.requireNonNull(authSession, "authSession");
        Map<String, String> notes = toNotes(challenge);
        for (Map.Entry<String, String> entry : notes.entrySet()) {
            authSession.setAuthNote(entry.getKey(), entry.getValue());
        }
    }

    public static Optional<CodeChallenge> load(AuthenticationSessionModel authSession) {
        Objects.requireNonNull(authSession, "authSession");
        Map<String, String> notes = new LinkedHashMap<>();
        for (String key : ALL_NOTES) {
            String value = authSession.getAuthNote(key);
            if (value != null) {
                notes.put(key, value);
            }
        }
        return fromNotes(notes);
    }

    public static void clear(AuthenticationSessionModel authSession) {
        Objects.requireNonNull(authSession, "authSession");
        for (String key : ALL_NOTES) {
            authSession.removeAuthNote(key);
        }
    }
}
