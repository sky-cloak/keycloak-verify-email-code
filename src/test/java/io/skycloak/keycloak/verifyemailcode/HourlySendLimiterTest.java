package io.skycloak.keycloak.verifyemailcode;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;
import org.keycloak.models.SingleUseObjectProvider;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

final class HourlySendLimiterTest {

    @Test
    void enforcesHourlyCapAcrossLimiterInstancesSharingTheStore() {
        MutableClock clock = new MutableClock(1_700_000_000L);
        InMemorySingleUseStore store = new InMemorySingleUseStore(clock);
        HourlySendLimiter firstSession = new HourlySendLimiter(store, clock);

        for (int i = 0; i < 5; i++) {
            HourlySendLimiter.Reservation d = firstSession.tryReserve("realm-a", "user-1", 5);
            assertTrue(d.allowed());
            assertEquals(0L, d.retryAfterSeconds());
            clock.advanceSeconds(60);
        }

        // A new limiter instance simulates restarting sign-in in a new authentication session.
        HourlySendLimiter restartedSession = new HourlySendLimiter(store, clock);
        HourlySendLimiter.Reservation blocked = restartedSession.tryReserve("realm-a", "user-1", 5);
        assertFalse(blocked.allowed());
        assertEquals(3300L, blocked.retryAfterSeconds());

        // Advancing past the first send's hour frees one slot.
        clock.advanceSeconds(3300L);
        HourlySendLimiter.Reservation afterWindow = restartedSession.tryReserve("realm-a", "user-1", 5);
        assertTrue(afterWindow.allowed());
    }

    @Test
    void enforcesHourlyCapUnderConcurrentRequests() throws Exception {
        MutableClock clock = new MutableClock(1_700_000_000L);
        InMemorySingleUseStore store = new InMemorySingleUseStore(clock);
        int threads = 20;
        int cap = 5;
        ExecutorService executor = Executors.newFixedThreadPool(threads);
        CountDownLatch ready = new CountDownLatch(threads);
        CountDownLatch start = new CountDownLatch(1);
        AtomicInteger allowed = new AtomicInteger();
        AtomicInteger blocked = new AtomicInteger();
        List<Future<?>> futures = new ArrayList<>(threads);

        try {
            for (int i = 0; i < threads; i++) {
                futures.add(executor.submit(() -> {
                    HourlySendLimiter sessionLimiter = new HourlySendLimiter(store, clock);
                    ready.countDown();
                    start.await();
                    if (sessionLimiter.tryReserve("realm-a", "user-1", cap).allowed()) {
                        allowed.incrementAndGet();
                    } else {
                        blocked.incrementAndGet();
                    }
                    return null;
                }));
            }
            assertTrue(ready.await(5, TimeUnit.SECONDS));
            start.countDown();
            for (Future<?> f : futures) {
                f.get(5, TimeUnit.SECONDS);
            }
        } finally {
            executor.shutdownNow();
        }

        assertEquals(cap, allowed.get());
        assertEquals(threads - cap, blocked.get());
    }

    @Test
    void isolatesCountersByRealmAndUser() {
        MutableClock clock = new MutableClock(1_700_000_000L);
        InMemorySingleUseStore store = new InMemorySingleUseStore(clock);
        HourlySendLimiter limiter = new HourlySendLimiter(store, clock);

        assertTrue(limiter.tryReserve("realm-a", "user-1", 1).allowed());
        assertFalse(limiter.tryReserve("realm-a", "user-1", 1).allowed());
        assertTrue(limiter.tryReserve("realm-a", "user-2", 1).allowed());
        assertTrue(limiter.tryReserve("realm-b", "user-1", 1).allowed());
    }

    @Test
    void zeroLimitDisablesCapAndCorruptEntryStillHoldsSlot() {
        MutableClock clock = new MutableClock(1_700_000_000L);
        InMemorySingleUseStore store = new InMemorySingleUseStore(clock);
        HourlySendLimiter limiter = new HourlySendLimiter(store, clock);

        for (int i = 0; i < 10; i++) {
            assertTrue(limiter.tryReserve("realm-a", "user-1", 0).allowed());
        }
        assertTrue(store.entries.isEmpty());

        store.put(HourlySendLimiter.slotKey("realm-a", "user-1", 0), 3600L, Map.of(HourlySendLimiter.NOTE_SENT_AT, "bad"));
        assertTrue(limiter.tryReserve("realm-a", "user-1", 2).allowed());
        HourlySendLimiter.Reservation blocked = limiter.tryReserve("realm-a", "user-1", 2);
        assertFalse(blocked.allowed());
        assertEquals(3600L, blocked.retryAfterSeconds());
    }

    @Test
    void releaseFreesReservedSlotForRetry() {
        MutableClock clock = new MutableClock(1_700_000_000L);
        InMemorySingleUseStore store = new InMemorySingleUseStore(clock);
        HourlySendLimiter limiter = new HourlySendLimiter(store, clock);

        HourlySendLimiter.Reservation first = limiter.tryReserve("realm-a", "user-1", 1);
        assertTrue(first.allowed());
        assertFalse(limiter.tryReserve("realm-a", "user-1", 1).allowed());

        limiter.release(first.slotKey());
        assertTrue(limiter.tryReserve("realm-a", "user-1", 1).allowed());
    }

    private static final class InMemorySingleUseStore implements SingleUseObjectProvider {
        private record Entry(Map<String, String> notes, long expiresAtEpochSeconds) {
        }

        private final ConcurrentHashMap<String, Entry> entries = new ConcurrentHashMap<>();
        private final Clock clock;

        private InMemorySingleUseStore(Clock clock) {
            this.clock = clock;
        }

        private long now() {
            return clock.millis() / 1000L;
        }

        private boolean isExpired(Entry entry) {
            return entry.expiresAtEpochSeconds() <= now();
        }

        @Override
        public void put(String key, long lifespanSeconds, Map<String, String> notes) {
            entries.put(key, new Entry(new HashMap<>(notes), now() + lifespanSeconds));
        }

        @Override
        public Map<String, String> get(String key) {
            Entry found = entries.get(key);
            if (found == null) {
                return null;
            }
            if (isExpired(found)) {
                entries.remove(key, found);
                return null;
            }
            return new HashMap<>(found.notes());
        }

        @Override
        public Map<String, String> remove(String key) {
            Entry removed = entries.remove(key);
            if (removed == null || isExpired(removed)) {
                return null;
            }
            return removed.notes();
        }

        @Override
        public boolean replace(String key, Map<String, String> notes) {
            boolean[] replaced = {false};
            entries.computeIfPresent(key, (k, existing) -> {
                if (isExpired(existing)) {
                    return null;
                }
                replaced[0] = true;
                return new Entry(new HashMap<>(notes), Long.MAX_VALUE);
            });
            return replaced[0];
        }

        @Override
        public boolean putIfAbsent(String key, long lifespanInSeconds) {
            boolean[] inserted = {false};
            entries.compute(key, (k, existing) -> {
                if (existing == null || isExpired(existing)) {
                    inserted[0] = true;
                    return new Entry(new HashMap<>(), now() + lifespanInSeconds);
                }
                return existing;
            });
            return inserted[0];
        }

        @Override
        public boolean contains(String key) {
            return get(key) != null;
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
