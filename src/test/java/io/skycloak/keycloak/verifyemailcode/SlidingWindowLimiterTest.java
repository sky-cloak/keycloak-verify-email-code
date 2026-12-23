package io.skycloak.keycloak.verifyemailcode;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

final class SlidingWindowLimiterTest {

    @Test
    void allowsUpToLimitThenBlocksWithoutRecordingBlockedHit() {
        List<Long> timestamps = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            SlidingWindowLimiter.Decision d = SlidingWindowLimiter.evaluate(timestamps, 1_000L + i * 10L, 3600L, 5);
            assertTrue(d.allowed());
            assertEquals(0L, d.retryAfterSeconds());
            timestamps = d.timestamps();
        }
        assertEquals(5, timestamps.size());

        SlidingWindowLimiter.Decision blocked = SlidingWindowLimiter.evaluate(timestamps, 1_100L, 3600L, 5);
        assertFalse(blocked.allowed());
        assertEquals(5, blocked.timestamps().size());
        assertEquals(3500L, blocked.retryAfterSeconds());
    }

    @Test
    void prunesEntriesAtOrBeforeCutoffAndAllowsAfterWindow() {
        List<Long> input = List.of(100L, 500L, 1_000L);
        SlidingWindowLimiter.Decision d = SlidingWindowLimiter.evaluate(input, 3_700L, 3600L, 3);
        assertTrue(d.allowed());
        assertEquals(List.of(500L, 1_000L, 3_700L), d.timestamps());
        // Original input is never mutated.
        assertEquals(List.of(100L, 500L, 1_000L), input);
    }

    @Test
    void nonPositiveLimitDisablesLimiter() {
        SlidingWindowLimiter.Decision d = SlidingWindowLimiter.evaluate(List.of(100L, 101L), 102L, 3600L, 0);
        assertTrue(d.allowed());
        assertEquals(List.of(), d.timestamps());
        assertEquals(0L, d.retryAfterSeconds());
    }
}
