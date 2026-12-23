package io.skycloak.keycloak.verifyemailcode;

import java.util.ArrayList;
import java.util.List;

/**
 * Pure sliding-window rate-limit arithmetic, kept free of Keycloak types so it can be
 * unit-tested without a running server.
 */
final class SlidingWindowLimiter {

    private SlidingWindowLimiter() {
    }

    /**
     * Evaluates a hit at {@code nowSeconds} against the prior {@code timestamps}.
     * Entries less than or equal to {@code nowSeconds - windowSeconds} are pruned.
     * A non-positive {@code limit} disables the limiter.
     */
    static Decision evaluate(List<Long> timestamps, long nowSeconds, long windowSeconds, int limit) {
        if (limit <= 0) {
            return new Decision(true, List.of(), 0L);
        }

        long cutoff = nowSeconds - windowSeconds;
        List<Long> pruned = new ArrayList<>();
        if (timestamps != null) {
            for (Long ts : timestamps) {
                if (ts != null && ts > cutoff) {
                    pruned.add(ts);
                }
            }
        }

        if (pruned.size() >= limit) {
            long oldest = pruned.get(0);
            for (Long ts : pruned) {
                if (ts < oldest) {
                    oldest = ts;
                }
            }
            long retryAfter = Math.max(1L, (oldest + windowSeconds) - nowSeconds);
            return new Decision(false, pruned, retryAfter);
        }

        pruned.add(nowSeconds);
        return new Decision(true, pruned, 0L);
    }

    record Decision(boolean allowed, List<Long> timestamps, long retryAfterSeconds) {
    }
}
