package io.phasetwo.keycloak.botprotection.store.keycloak;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.keycloak.models.SingleUseObjectProvider;

class SingleUseObjectStoreTest {

  /** In-memory stand-in that never expires and counts writes. */
  static final class FakeSingleUse implements SingleUseObjectProvider {
    final Map<String, Long> keys = new HashMap<>();
    int writes;

    @Override
    public boolean putIfAbsent(String key, long lifespanInSeconds) {
      writes++;
      return keys.putIfAbsent(key, lifespanInSeconds) == null;
    }

    @Override
    public boolean contains(String key) {
      return keys.containsKey(key);
    }

    @Override
    public void put(String key, long lifespanSeconds, Map<String, String> notes) {
      throw new UnsupportedOperationException();
    }

    @Override
    public Map<String, String> get(String key) {
      throw new UnsupportedOperationException();
    }

    @Override
    public Map<String, String> remove(String key) {
      throw new UnsupportedOperationException();
    }

    @Override
    public boolean replace(String key, Map<String, String> notes) {
      throw new UnsupportedOperationException();
    }

    @Override
    public void close() {}
  }

  final FakeSingleUse singleUse = new FakeSingleUse();
  final SingleUseObjectStore store = new SingleUseObjectStore(singleUse);

  @Test
  void tryAcquireTakesUpToLimitSlotsWithTheWindowAsLifespan() {
    assertTrue(store.tryAcquire("r:ip", 3, Duration.ofSeconds(600)));
    assertTrue(store.tryAcquire("r:ip", 3, Duration.ofSeconds(600)));
    assertTrue(store.tryAcquire("r:ip", 3, Duration.ofSeconds(600)));
    assertFalse(store.tryAcquire("r:ip", 3, Duration.ofSeconds(600)));
    assertEquals(Map.of("bp:r:ip#0", 600L, "bp:r:ip#1", 600L, "bp:r:ip#2", 600L), singleUse.keys);
  }

  @Test
  void saturatedKeyCostsReadsOnly() {
    for (int i = 0; i < 3; i++) store.tryAcquire("r:ip", 3, Duration.ofSeconds(600));
    int writesWhenFull = singleUse.writes;
    for (int i = 0; i < 10; i++) assertFalse(store.tryAcquire("r:ip", 3, Duration.ofSeconds(600)));
    assertEquals(writesWhenFull, singleUse.writes);
  }

  @Test
  void claimOnceIsSingleUse() {
    assertTrue(store.claimOnce("r:altcha:SHA-512:c", Duration.ofSeconds(60)));
    assertFalse(store.claimOnce("r:altcha:SHA-512:c", Duration.ofSeconds(60)));
  }

  @Test
  void putIfAbsentIsPrefixedAndRoundsUpToWholeSeconds() {
    assertTrue(store.putIfAbsent("r:user", Duration.ofMillis(1500)));
    assertFalse(store.putIfAbsent("r:user", Duration.ofSeconds(60)));
    assertEquals(2L, singleUse.keys.get("bp:r:user"));
  }
}
