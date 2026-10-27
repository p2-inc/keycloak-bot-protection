package io.phasetwo.keycloak.botprotection.store.memory;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import org.junit.jupiter.api.Test;

class MemoryStoreTest {

  /** A clock the test moves by hand. */
  static final class ManualClock extends Clock {
    Instant now = Instant.parse("2026-10-27T12:00:00Z");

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
      return now;
    }
  }

  final ManualClock clock = new ManualClock();

  @Test
  void putIfAbsentHoldsUntilExpiry() {
    MemoryStore store = new MemoryStore(100, clock);
    assertTrue(store.putIfAbsent("k", Duration.ofSeconds(60)));
    assertFalse(store.putIfAbsent("k", Duration.ofSeconds(60)));
    clock.now = clock.now.plusSeconds(59);
    assertFalse(store.putIfAbsent("k", Duration.ofSeconds(60)));
    clock.now = clock.now.plusSeconds(1);
    assertTrue(store.putIfAbsent("k", Duration.ofSeconds(60)));
  }

  @Test
  void tryAcquireAllowsLimitPerWindowAndFreesSlotsAsTheyExpire() {
    MemoryStore store = new MemoryStore(100, clock);
    Duration window = Duration.ofSeconds(600);
    assertTrue(store.tryAcquire("ip", 2, window));
    clock.now = clock.now.plusSeconds(300);
    assertTrue(store.tryAcquire("ip", 2, window));
    assertFalse(store.tryAcquire("ip", 2, window));
    clock.now = clock.now.plusSeconds(300);
    assertTrue(store.tryAcquire("ip", 2, window), "first slot expired");
    assertFalse(store.tryAcquire("ip", 2, window));
  }

  @Test
  void fullStorePurgesExpiredEntriesFirst() {
    MemoryStore store = new MemoryStore(2, clock);
    store.putIfAbsent("a", Duration.ofSeconds(1));
    store.putIfAbsent("b", Duration.ofSeconds(1));
    clock.now = clock.now.plusSeconds(2);
    assertTrue(store.putIfAbsent("c", Duration.ofSeconds(60)));
    assertEquals(1, store.size());
  }

  @Test
  void fullStoreOfLiveEntriesFailsOpen() {
    MemoryStore store = new MemoryStore(2, clock);
    store.putIfAbsent("a", Duration.ofSeconds(60));
    store.putIfAbsent("b", Duration.ofSeconds(60));
    assertTrue(store.putIfAbsent("c", Duration.ofSeconds(60)));
    assertTrue(store.putIfAbsent("c", Duration.ofSeconds(60)), "not tracked while full");
    assertFalse(store.putIfAbsent("a", Duration.ofSeconds(60)), "existing keys still hold");
  }
}
