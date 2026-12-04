package io.phasetwo.keycloak.botprotection.verifier.altcha;

import com.google.auto.service.AutoService;
import io.phasetwo.keycloak.botprotection.store.BotProtectionStoreProvider;
import io.phasetwo.keycloak.botprotection.verifier.CaptchaVerifierProvider;
import io.phasetwo.keycloak.botprotection.verifier.CaptchaVerifierProviderFactory;
import java.time.Clock;
import java.time.Duration;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;

/**
 * Server config (realm defaults; each can be overridden per realm): {@code
 * KC_SPI_CAPTCHA_VERIFIER_ALTCHA_ALGORITHM} ({@code SHA-512} or {@code SHA-256}, default {@code
 * SHA-512}), {@code ..._MAX_NUMBER} (difficulty, default 100000), {@code ..._EXPIRES_SECONDS}
 * (challenge lifetime, default 600) and {@code ..._CHALLENGE_RATE_LIMIT} (challenges per client
 * address per minute per realm, default 60, 0 disables).
 */
@JBossLog
@AutoService(CaptchaVerifierProviderFactory.class)
public class AltchaVerifierFactory implements CaptchaVerifierProviderFactory {

  private AltchaSettings defaults = AltchaSettings.DEFAULTS;

  @Override
  public CaptchaVerifierProvider create(KeycloakSession session) {
    return new AltchaVerifier(
        (key, remaining) ->
            store(session).claimOnce(realm(session).getId() + ":altcha:" + key, remaining),
        (key, limit, window) ->
            store(session)
                .tryAcquire(realm(session).getId() + ":altcha-issue:" + key, limit, window),
        new RealmHmacKeys(session),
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
        defaults,
        Clock.systemUTC());
  }

  private static BotProtectionStoreProvider store(KeycloakSession session) {
    return session.getProvider(BotProtectionStoreProvider.class);
  }

  private static RealmModel realm(KeycloakSession session) {
    return session.getContext().getRealm();
  }

  @Override
  public void init(Config.Scope config) {
    String algorithm = config.get("algorithm", AltchaSettings.DEFAULT_ALGORITHM).trim();
    if (!AltchaChallenges.ALGORITHMS.contains(algorithm)) {
      log.warnf(
          "Unsupported ALTCHA algorithm %s; using %s", algorithm, AltchaSettings.DEFAULT_ALGORITHM);
      algorithm = AltchaSettings.DEFAULT_ALGORITHM;
    }
    defaults =
        new AltchaSettings(
            algorithm,
            AltchaSettings.clamp(
                config.getInt("maxNumber", AltchaSettings.DEFAULT_MAX_NUMBER),
                AltchaSettings.MIN_MAX_NUMBER,
                AltchaSettings.MAX_MAX_NUMBER),
            Duration.ofSeconds(
                AltchaSettings.clamp(
                    config.getInt("expiresSeconds", AltchaSettings.DEFAULT_EXPIRES_SECONDS),
                    AltchaSettings.MIN_EXPIRES_SECONDS,
                    AltchaSettings.MAX_EXPIRES_SECONDS)),
            AltchaSettings.clamp(
                config.getInt("challengeRateLimit", AltchaSettings.DEFAULT_RATE_LIMIT),
                0,
                AltchaSettings.MAX_RATE_LIMIT));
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
