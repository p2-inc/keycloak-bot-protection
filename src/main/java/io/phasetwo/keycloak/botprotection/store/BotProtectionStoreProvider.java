package io.phasetwo.keycloak.botprotection.store;

import java.time.Duration;
import org.keycloak.provider.Provider;

/** Short-lived keys for throttles. Keys are namespaced by the caller (realm and purpose). */
public interface BotProtectionStoreProvider extends Provider {

  /**
   * Takes one of {@code limit} slots for the key, each held for {@code window} from when it was
   * taken. Allows at most {@code limit} acquisitions in any {@code window}-long interval.
   *
   * @param key the key
   * @param limit how many acquisitions a window allows
   * @param window how long each acquisition is held
   * @return true if a slot was taken, false if all are held
   */
  boolean tryAcquire(String key, int limit, Duration window);

  /**
   * Sets the key if absent or expired.
   *
   * @param key the key
   * @param ttl how long the key is held
   * @return true if the key was set, false if it was already held
   */
  boolean putIfAbsent(String key, Duration ttl);

  /**
   * Records a single-use key, such as a solved challenge, failing closed: unlike {@link
   * #putIfAbsent}, which a throttle may let through when the store cannot record the key, this
   * returns false whenever the use was not recorded.
   *
   * @param key the key
   * @param ttl how long the key is held
   * @return true only if this call recorded the key
   */
  boolean claimOnce(String key, Duration ttl);
}
