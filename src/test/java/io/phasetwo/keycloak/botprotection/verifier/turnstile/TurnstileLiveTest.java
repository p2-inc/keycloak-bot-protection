package io.phasetwo.keycloak.botprotection.verifier.turnstile;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.phasetwo.keycloak.botprotection.verifier.VendorConfig;
import io.phasetwo.keycloak.botprotection.verifier.VerificationRequest;
import io.phasetwo.keycloak.botprotection.verifier.VerificationStatus;
import io.phasetwo.keycloak.botprotection.verifier.http.VendorHttp;
import java.time.Duration;
import java.util.Map;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClients;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

/**
 * Calls the real Turnstile siteverify endpoint with Cloudflare's documented test secrets, which
 * accept the dummy token. Needs network access, so it runs with the integration tests.
 */
@EnabledIfSystemProperty(named = "include.integration", matches = "true")
class TurnstileLiveTest {

  static final String ALWAYS_PASSES = "1x0000000000000000000000000000000AA";
  static final String ALWAYS_FAILS = "2x0000000000000000000000000000000AA";
  static final String DUMMY_TOKEN = "XXXX.DUMMY.TOKEN.XXXX";

  static final CloseableHttpClient client = HttpClients.createDefault();

  @AfterAll
  static void closeClient() throws Exception {
    client.close();
  }

  VerificationStatus verify(String secret) {
    TurnstileVerifier verifier =
        new TurnstileVerifier(
            new VendorHttp(() -> client, Duration.ofSeconds(10)),
            TurnstileVerifier.DEFAULT_SITEVERIFY_URL);
    VendorConfig config =
        new VendorConfig(
            "turnstile", Map.of("site-key", "1x00000000000000000000AA", "secret", secret));
    return verifier
        .verify(config, VerificationRequest.builder().token(DUMMY_TOKEN).build())
        .getStatus();
  }

  @Test
  void passingTestSecretIsValid() {
    assertEquals(VerificationStatus.VALID, verify(ALWAYS_PASSES));
  }

  @Test
  void failingTestSecretIsInvalid() {
    assertEquals(VerificationStatus.INVALID, verify(ALWAYS_FAILS));
  }
}
