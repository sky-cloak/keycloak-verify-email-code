package io.skycloak.keycloak.verifyemailcode;

import java.time.Clock;
import java.util.Map;
import java.util.Objects;

import org.keycloak.models.KeycloakSession;
import org.keycloak.models.SingleUseObjectProvider;

/**
 * Server-wide hourly send cap per user, backed by Keycloak's {@link SingleUseObjectProvider}.
 * Because entries are keyed by realm and user id rather than authentication session,
 * restarting sign-in does not reset the counter.
 *
 * <p>Each send reserves one of {@code maxSendsPerHour} slot keys atomically with
 * {@link SingleUseObjectProvider#putIfAbsent(String, long)} so parallel requests across
 * authentication sessions cannot bypass the cap.
 */
public final class HourlySendLimiter {

    static final String KEY_PREFIX = "skycloak-vec-send:";
    static final String NOTE_SENT_AT = "ts";

    private final SingleUseObjectProvider store;
    private final Clock clock;

    public HourlySendLimiter(KeycloakSession session) {
        this(Objects.requireNonNull(session, "session").singleUseObjects(), Clock.systemUTC());
    }

    public HourlySendLimiter(SingleUseObjectProvider store, Clock clock) {
        this.store = Objects.requireNonNull(store, "store");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /**
     * Atomically reserves a send slot for the user inside the one-hour window.
     * Callers should check resend cooldown before calling this method
     * so refused resends do not consume an hourly send slot.
     */
    public Decision tryConsume(String realmId, String userId, int maxSendsPerHour) {
        Reservation reservation = tryReserve(realmId, userId, maxSendsPerHour);
        return new Decision(reservation.allowed(), reservation.retryAfterSeconds());
    }

    Reservation tryReserve(String realmId, String userId, int maxSendsPerHour) {
        if (maxSendsPerHour <= 0) {
            return new Reservation(true, 0L, null);
        }
        long now = clock.millis() / 1000L;

        for (int slot = 0; slot < maxSendsPerHour; slot++) {
            String key = slotKey(realmId, userId, slot);
            if (store.putIfAbsent(key, VerifyEmailCodeSettings.SEND_WINDOW_SECONDS)) {
                store.put(key, VerifyEmailCodeSettings.SEND_WINDOW_SECONDS, Map.of(NOTE_SENT_AT, Long.toString(now)));
                return new Reservation(true, 0L, key);
            }
        }
        return new Reservation(false, computeRetryAfterSeconds(realmId, userId, maxSendsPerHour, now), null);
    }

    void release(String slotKey) {
        if (slotKey != null) {
            store.remove(slotKey);
        }
    }

    static String keyFor(String realmId, String userId) {
        String realm = realmId == null || realmId.isBlank() ? "unknown" : realmId;
        String user = userId == null || userId.isBlank() ? "unknown" : userId;
        return KEY_PREFIX + realm + ":" + user;
    }

    static String slotKey(String realmId, String userId, int slot) {
        return keyFor(realmId, userId) + ":" + slot;
    }

    private long computeRetryAfterSeconds(String realmId, String userId, int maxSendsPerHour, long now) {
        long cutoff = now - VerifyEmailCodeSettings.SEND_WINDOW_SECONDS;
        Long oldest = null;
        for (int slot = 0; slot < maxSendsPerHour; slot++) {
            Long sentAt = parseTimestamp(store.get(slotKey(realmId, userId, slot)));
            if (sentAt != null && sentAt > cutoff && (oldest == null || sentAt < oldest)) {
                oldest = sentAt;
            }
        }
        if (oldest == null) {
            return VerifyEmailCodeSettings.SEND_WINDOW_SECONDS;
        }
        return Math.max(1L, (oldest + VerifyEmailCodeSettings.SEND_WINDOW_SECONDS) - now);
    }

    private static Long parseTimestamp(Map<String, String> notes) {
        if (notes == null) {
            return null;
        }
        String raw = notes.get(NOTE_SENT_AT);
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            return Long.parseLong(raw.trim());
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    public record Decision(boolean allowed, long retryAfterSeconds) {
    }

    record Reservation(boolean allowed, long retryAfterSeconds, String slotKey) {
    }
}
