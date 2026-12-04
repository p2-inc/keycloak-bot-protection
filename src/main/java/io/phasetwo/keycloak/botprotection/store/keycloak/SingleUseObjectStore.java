package io.phasetwo.keycloak.botprotection.store.keycloak;

import io.phasetwo.keycloak.botprotection.store.BotProtectionStoreProvider;
import java.time.Duration;
import org.keycloak.models.SingleUseObjectProvider;

/**
 * Store on Keycloak's own {@link SingleUseObjectProvider}, so it follows whatever backs that store
 * in the running server: Infinispan, remote Infinispan, or (26.8+) the database. Cluster-wide.
 *
 * <p>Each rate-limit slot is a separate key. Slots are checked with reads before any write, so a key
 * whose slots are all held costs reads only, which matters when the backing store is a database
 * under a flood.
 */
public class SingleUseObjectStore implements BotProtectionStoreProvider {

  static final String PREFIX = "bp:";

  private final SingleUseObjectProvider singleUse;

  public SingleUseObjectStore(SingleUseObjectProvider singleUse) {
    this.singleUse = singleUse;
  }

  @Override
  public boolean tryAcquire(String key, int limit, Duration window) {
    long ttl = seconds(window);
    for (int i = 0; i < limit; i++) {
      String slot = PREFIX + key + "#" + i;
      if (!singleUse.contains(slot) && singleUse.putIfAbsent(slot, ttl)) return true;
    }
    return false;
  }

  @Override
  public boolean putIfAbsent(String key, Duration ttl) {
    return singleUse.putIfAbsent(PREFIX + key, seconds(ttl));
  }

  @Override
  public boolean claimOnce(String key, Duration ttl) {
    return singleUse.putIfAbsent(PREFIX + key, seconds(ttl));
  }

  private static long seconds(Duration duration) {
    return Math.max(1, (duration.toMillis() + 999) / 1000);
  }

  @Override
  public void close() {}
}
