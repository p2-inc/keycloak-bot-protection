package io.phasetwo.keycloak.botprotection.verifier.altcha;

import com.google.auto.service.AutoService;
import io.phasetwo.keycloak.botprotection.store.BotProtectionStoreProvider;
import io.phasetwo.keycloak.botprotection.verifier.CaptchaVerifierProvider;
import io.phasetwo.keycloak.botprotection.verifier.CaptchaVerifierProviderFactory;
import java.time.Clock;
import java.time.Duration;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;

/**
 * Server config: {@code KC_SPI_CAPTCHA_VERIFIER_ALTCHA_MAX_NUMBER} (difficulty, default 100000) and
 * {@code KC_SPI_CAPTCHA_VERIFIER_ALTCHA_EXPIRES_SECONDS} (challenge lifetime, default 600).
 */
@AutoService(CaptchaVerifierProviderFactory.class)
public class AltchaVerifierFactory implements CaptchaVerifierProviderFactory {

  private int maxNumber;
  private Duration ttl;

  @Override
  public CaptchaVerifierProvider create(KeycloakSession session) {
    return new AltchaVerifier(
        (key, remaining) -> {
          RealmModel realm = session.getContext().getRealm();
          return session
              .getProvider(BotProtectionStoreProvider.class)
              .putIfAbsent(realm.getId() + ":altcha:" + key, remaining);
        },
        () -> {
          RealmModel realm = session.getContext().getRealm();
          if (realm == null || session.getContext().getUri() == null) return null;
          return session
              .getContext()
              .getUri()
              .getBaseUriBuilder()
              .path("realms")
              .path(realm.getName())
              .path("bot-protection/altcha/challenge")
              .build()
              .getRawPath();
        },
        ttl,
        maxNumber,
        Clock.systemUTC());
  }

  @Override
  public void init(Config.Scope config) {
    maxNumber = Math.max(1000, config.getInt("maxNumber", 100000));
    ttl = Duration.ofSeconds(Math.max(30, config.getInt("expiresSeconds", 600)));
  }

  @Override
  public void postInit(KeycloakSessionFactory factory) {}

  @Override
  public void close() {}

  @Override
  public String getId() {
    return AltchaVerifier.VENDOR;
  }
}
