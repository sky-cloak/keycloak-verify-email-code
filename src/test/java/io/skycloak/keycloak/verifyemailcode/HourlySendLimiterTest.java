package io.skycloak.keycloak.verifyemailcode;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.keycloak.models.SingleUseObjectProvider;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

final class HourlySendLimiterTest {

    @Test
    void enforcesHourlyCapAcrossLimiterInstancesSharingTheStore() {
        InMemorySingleUseStore store = new InMemorySingleUseStore();
        MutableClock clock = new MutableClock(1_700_000_000L);
        HourlySendLimiter firstSession = new HourlySendLimiter(store, clock);

        for (int i = 0; i < 5; i++) {
            HourlySendLimiter.Decision d = firstSession.tryConsume("realm-a", "user-1", 5);
            assertTrue(d.allowed());
            assertEquals(0L, d.retryAfterSeconds());
            clock.advanceSeconds(60);
        }

        // A new limiter instance simulates restarting sign-in in a new authentication session.
        HourlySendLimiter restartedSession = new HourlySendLimiter(store, clock);
        HourlySendLimiter.Decision blocked = restartedSession.tryConsume("realm-a", "user-1", 5);
        assertFalse(blocked.allowed());
        assertEquals(3300L, blocked.retryAfterSeconds());

        // Advancing past the first send's hour frees one slot.
        clock.advanceSeconds(3300L);
        HourlySendLimiter.Decision afterWindow = restartedSession.tryConsume("realm-a", "user-1", 5);
        assertTrue(afterWindow.allowed());
    }

    @Test
    void isolatesCountersByRealmAndUser() {
        InMemorySingleUseStore store = new InMemorySingleUseStore();
        MutableClock clock = new MutableClock(1_700_000_000L);
        HourlySendLimiter limiter = new HourlySendLimiter(store, clock);

        assertTrue(limiter.tryConsume("realm-a", "user-1", 1).allowed());
        assertFalse(limiter.tryConsume("realm-a", "user-1", 1).allowed());
        assertTrue(limiter.tryConsume("realm-a", "user-2", 1).allowed());
        assertTrue(limiter.tryConsume("realm-b", "user-1", 1).allowed());
    }

    @Test
    void zeroLimitDisablesCapAndCorruptEntryIsIgnored() {
        InMemorySingleUseStore store = new InMemorySingleUseStore();
        MutableClock clock = new MutableClock(1_700_000_000L);
        HourlySendLimiter limiter = new HourlySendLimiter(store, clock);

        for (int i = 0; i < 10; i++) {
            assertTrue(limiter.tryConsume("realm-a", "user-1", 0).allowed());
        }
        assertTrue(store.entries.isEmpty());

        store.put(HourlySendLimiter.keyFor("realm-a", "user-1"), 3600L, Map.of(HourlySendLimiter.NOTE_TIMESTAMPS, "bad,1700000000"));
        assertTrue(limiter.tryConsume("realm-a", "user-1", 2).allowed());
        assertFalse(limiter.tryConsume("realm-a", "user-1", 2).allowed());
    }

    private static final class InMemorySingleUseStore implements SingleUseObjectProvider {
        private final Map<String, Map<String, String>> entries = new HashMap<>();

        @Override
        public void put(String key, long lifespanSeconds, Map<String, String> notes) {
            entries.put(key, new HashMap<>(notes));
        }

        @Override
        public Map<String, String> get(String key) {
            Map<String, String> found = entries.get(key);
            return found == null ? null : new HashMap<>(found);
        }

        @Override
        public Map<String, String> remove(String key) {
            return entries.remove(key);
        }

        @Override
        public boolean replace(String key, Map<String, String> notes) {
            if (!entries.containsKey(key)) {
                return false;
            }
            entries.put(key, new HashMap<>(notes));
            return true;
        }

        @Override
        public boolean putIfAbsent(String key, long lifespanInSeconds) {
            if (entries.containsKey(key)) {
                return false;
            }
            entries.put(key, new HashMap<>());
            return true;
        }

        @Override
        public boolean contains(String key) {
            return entries.containsKey(key);
        }

        @Override
        public void close() {
        }
    }

    private static final class MutableClock extends Clock {
        private long epochSeconds;

        private MutableClock(long epochSeconds) {
            this.epochSeconds = epochSeconds;
        }

        void advanceSeconds(long seconds) {
            this.epochSeconds += seconds;
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return Instant.ofEpochSecond(epochSeconds);
        }
    }
}
