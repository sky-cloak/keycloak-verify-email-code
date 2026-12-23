package io.skycloak.keycloak.verifyemailcode;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import org.keycloak.models.KeycloakSession;
import org.keycloak.models.SingleUseObjectProvider;

/**
 * Server-wide hourly send cap per user, backed by Keycloak's {@link SingleUseObjectProvider}.
 * Because entries are keyed by realm and user id rather than authentication session,
 * restarting sign-in does not reset the counter.
 */
public final class HourlySendLimiter {

    static final String KEY_PREFIX = "skycloak-vec-send:";
    static final String NOTE_TIMESTAMPS = "ts";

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
     * Checks whether a send is allowed for the user inside the one-hour sliding window and
     * records it if allowed. Callers should check resend cooldown before calling this method
     * so refused resends do not consume an hourly send slot.
     */
    public Decision tryConsume(String realmId, String userId, int maxSendsPerHour) {
        if (maxSendsPerHour <= 0) {
            return new Decision(true, 0L);
        }
        String key = keyFor(realmId, userId);
        long now = clock.millis() / 1000L;

        List<Long> existing = parse(store.get(key));
        SlidingWindowLimiter.Decision decision = SlidingWindowLimiter.evaluate(
                existing, now, VerifyEmailCodeSettings.SEND_WINDOW_SECONDS, maxSendsPerHour);

        if (decision.allowed()) {
            Map<String, String> notes = Map.of(NOTE_TIMESTAMPS, serialize(decision.timestamps()));
            store.remove(key);
            store.put(key, VerifyEmailCodeSettings.SEND_WINDOW_SECONDS, notes);
        }
        return new Decision(decision.allowed(), decision.retryAfterSeconds());
    }

    static String keyFor(String realmId, String userId) {
        String realm = realmId == null || realmId.isBlank() ? "unknown" : realmId;
        String user = userId == null || userId.isBlank() ? "unknown" : userId;
        return KEY_PREFIX + realm + ":" + user;
    }

    private static List<Long> parse(Map<String, String> notes) {
        if (notes == null) {
            return List.of();
        }
        String raw = notes.get(NOTE_TIMESTAMPS);
        if (raw == null || raw.isBlank()) {
            return List.of();
        }
        List<Long> out = new ArrayList<>();
        for (String part : raw.split(",")) {
            String trimmed = part.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            try {
                out.add(Long.parseLong(trimmed));
            } catch (NumberFormatException ignored) {
                // Skip a corrupt entry rather than blocking the user indefinitely.
            }
        }
        return out;
    }

    private static String serialize(List<Long> timestamps) {
        StringBuilder sb = new StringBuilder();
        for (Long ts : timestamps) {
            if (sb.length() > 0) {
                sb.append(',');
            }
            sb.append(ts);
        }
        return sb.toString();
    }

    public record Decision(boolean allowed, long retryAfterSeconds) {
    }
}
