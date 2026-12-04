package io.phasetwo.keycloak.botprotection.store.memory;

import io.phasetwo.keycloak.botprotection.store.BotProtectionStoreProvider;
import java.time.Clock;
import java.time.Duration;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import lombok.extern.jbosslog.JBossLog;

/**
 * Node-local store, for single-node and development setups. Counts per Keycloak node, so with N
 * nodes a limit is effectively up to N times higher and a single-use key (an ALTCHA solution) can
 * be used once per node; in exchange it puts no load on any shared store. Bounded: when full of
 * live entries, throttles let requests through ({@link #tryAcquire}, {@link #putIfAbsent}) while
 * single-use keys are refused ({@link #claimOnce}), and a warning is logged.
 */
@JBossLog
public class MemoryStore implements BotProtectionStoreProvider {

  private final ConcurrentHashMap<String, Long> expiries = new ConcurrentHashMap<>();
  private final AtomicBoolean warnedFull = new AtomicBoolean();
  private final int maxEntries;
  private final Clock clock;

  public MemoryStore(int maxEntries, Clock clock) {
    this.maxEntries = maxEntries;
    this.clock = clock;
  }

  @Override
  public boolean tryAcquire(String key, int limit, Duration window) {
    for (int i = 0; i < limit; i++) {
      if (putIfAbsent(key + "#" + i, window)) return true;
    }
    return false;
  }

  @Override
  public boolean putIfAbsent(String key, Duration ttl) {
    return put(key, ttl, true);
  }

  @Override
  public boolean claimOnce(String key, Duration ttl) {
    return put(key, ttl, false);
  }

  private boolean put(String key, Duration ttl, boolean whenFull) {
    long now = clock.millis();
    if (expiries.size() >= maxEntries && !expiries.containsKey(key)) {
      expiries.values().removeIf(expiry -> expiry <= now);
      if (expiries.size() >= maxEntries) {
        if (warnedFull.compareAndSet(false, true)) {
          log.warnf(
              "Bot-protection memory store is full (%d entries); throttles allow requests and"
                  + " single-use keys are refused",
              maxEntries);
        }
        return whenFull;
      }
    }
    AtomicBoolean set = new AtomicBoolean();
    expiries.compute(
        key,
        (k, expiry) -> {
          if (expiry == null || expiry <= now) {
            set.set(true);
            return now + ttl.toMillis();
          }
          return expiry;
        });
    return set.get();
  }

  int size() {
    return expiries.size();
  }

  @Override
  public void close() {}
}
