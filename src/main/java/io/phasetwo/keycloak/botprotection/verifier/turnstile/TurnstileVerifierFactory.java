package io.phasetwo.keycloak.botprotection.verifier.turnstile;

import com.google.auto.service.AutoService;
import io.phasetwo.keycloak.botprotection.verifier.CaptchaVerifierProvider;
import io.phasetwo.keycloak.botprotection.verifier.CaptchaVerifierProviderFactory;
import io.phasetwo.keycloak.botprotection.verifier.http.VendorHttp;
import java.time.Duration;
import org.keycloak.Config;
import org.keycloak.connections.httpclient.HttpClientProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

/**
 * Server config: {@code KC_SPI_CAPTCHA_VERIFIER_TURNSTILE_SITEVERIFY_URL} (for testing) and {@code
 * KC_SPI_CAPTCHA_VERIFIER_TURNSTILE_TIMEOUT_MS} (default 3000).
 */
@AutoService(CaptchaVerifierProviderFactory.class)
public class TurnstileVerifierFactory implements CaptchaVerifierProviderFactory {

  private String siteverifyUrl;
  private Duration timeout;

  @Override
  public CaptchaVerifierProvider create(KeycloakSession session) {
    VendorHttp http =
        new VendorHttp(
            () -> session.getProvider(HttpClientProvider.class).getHttpClient(), timeout);
    return new TurnstileVerifier(http, siteverifyUrl);
  }

  @Override
  public void init(Config.Scope config) {
    siteverifyUrl = config.get("siteverifyUrl", TurnstileVerifier.DEFAULT_SITEVERIFY_URL);
    timeout = Duration.ofMillis(config.getInt("timeoutMs", 3000));
  }

  @Override
  public void postInit(KeycloakSessionFactory factory) {}

  @Override
  public void close() {}

  @Override
  public String getId() {
    return TurnstileVerifier.VENDOR;
  }
}
