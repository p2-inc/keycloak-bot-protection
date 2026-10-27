package io.phasetwo.keycloak.botprotection.verifier.recaptcha;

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
 * Server config: {@code KC_SPI_CAPTCHA_VERIFIER_RECAPTCHA_V3_SITEVERIFY_URL} (for testing) and {@code
 * KC_SPI_CAPTCHA_VERIFIER_RECAPTCHA_V3_TIMEOUT_MS} (default 3000).
 */
@AutoService(CaptchaVerifierProviderFactory.class)
public class RecaptchaV3VerifierFactory implements CaptchaVerifierProviderFactory {

  private String siteverifyUrl;
  private Duration timeout;

  @Override
  public CaptchaVerifierProvider create(KeycloakSession session) {
    VendorHttp http =
        new VendorHttp(
            () -> session.getProvider(HttpClientProvider.class).getHttpClient(), timeout);
    return new RecaptchaV3Verifier(http, siteverifyUrl);
  }

  @Override
  public void init(Config.Scope config) {
    siteverifyUrl = config.get("siteverifyUrl", RecaptchaV3Verifier.DEFAULT_SITEVERIFY_URL);
    timeout = Duration.ofMillis(config.getInt("timeoutMs", 3000));
  }

  @Override
  public void postInit(KeycloakSessionFactory factory) {}

  @Override
  public void close() {}

  @Override
  public String getId() {
    return RecaptchaV3Verifier.VENDOR;
  }
}
