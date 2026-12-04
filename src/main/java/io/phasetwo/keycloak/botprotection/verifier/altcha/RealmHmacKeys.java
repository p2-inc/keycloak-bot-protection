package io.phasetwo.keycloak.botprotection.verifier.altcha;

import java.util.Optional;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.crypto.Algorithm;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

/**
 * The current realm's HS512 keys through Keycloak's {@code KeyManager}, the same keys Keycloak signs
 * its own action tokens with. Realms get an {@code hmac-generated-hs512} provider by default, and
 * Keycloak creates a fallback key if a realm has none. ALTCHA never uses the key directly: it
 * derives its own signing key from it (see {@link AltchaChallenges}).
 *
 * <p>Rotating: add a new HS512 key provider with a higher priority and keep the old one enabled
 * (passive) for at least the challenge lifetime, so challenges already issued still verify.
 */
@JBossLog
public class RealmHmacKeys implements AltchaKeys {

  private final KeycloakSession session;

  public RealmHmacKeys(KeycloakSession session) {
    this.session = session;
  }

  @Override
  public Optional<Key> active() {
    RealmModel realm = session.getContext().getRealm();
    if (realm == null) return Optional.empty();
    try {
      return toKey(session.keys().getActiveKey(realm, KeyUse.SIG, Algorithm.HS512));
    } catch (RuntimeException e) {
      log.warnf("No active HS512 key in realm %s for ALTCHA: %s", realm.getName(), e.toString());
      return Optional.empty();
    }
  }

  @Override
  public Optional<Key> byKid(String kid) {
    RealmModel realm = session.getContext().getRealm();
    if (realm == null || kid == null) return Optional.empty();
    KeyWrapper key = session.keys().getKey(realm, kid, KeyUse.SIG, Algorithm.HS512);
    if (key == null || key.getStatus() == null || !key.getStatus().isEnabled()) {
      return Optional.empty();
    }
    return toKey(key);
  }

  private static Optional<Key> toKey(KeyWrapper key) {
    if (key == null || key.getSecretKey() == null || key.getSecretKey().getEncoded() == null) {
      return Optional.empty();
    }
    return Optional.of(new Key(key.getKid(), key.getSecretKey().getEncoded()));
  }
}
