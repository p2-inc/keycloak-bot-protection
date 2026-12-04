package io.phasetwo.keycloak.botprotection.verifier.altcha;

import java.util.Optional;

/**
 * The keys ALTCHA challenges are signed with. In the server these are the realm's HS512 keys from
 * Keycloak's key manager ({@link RealmHmacKeys}), so Keycloak stores and rotates them; a challenge
 * names its key by id, and verification accepts any key that is still enabled (active or passive).
 */
public interface AltchaKeys {

  /**
   * A signing key.
   *
   * @param kid the key id, carried in the challenge's salt
   * @param secret the raw key material
   */
  record Key(String kid, byte[] secret) {}

  /**
   * Returns the key new challenges are signed with.
   *
   * @return the active key, or empty when the realm has none
   */
  Optional<Key> active();

  /**
   * Returns an enabled key, active or passive, by id.
   *
   * @param kid the key id
   * @return the key, or empty when it is unknown or disabled
   */
  Optional<Key> byKid(String kid);
}
