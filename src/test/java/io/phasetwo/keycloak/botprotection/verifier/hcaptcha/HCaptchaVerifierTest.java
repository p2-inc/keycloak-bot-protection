package io.phasetwo.keycloak.botprotection.verifier.hcaptcha;

import static com.github.tomakehurst.wiremock.client.WireMock.containing;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.wireMockConfig;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.github.tomakehurst.wiremock.junit5.WireMockExtension;
import io.phasetwo.keycloak.botprotection.verifier.VendorConfig;
import io.phasetwo.keycloak.botprotection.verifier.VerificationRequest;
import io.phasetwo.keycloak.botprotection.verifier.VerificationResult;
import io.phasetwo.keycloak.botprotection.verifier.VerificationStatus;
import io.phasetwo.keycloak.botprotection.verifier.http.VendorHttp;
import java.time.Duration;
import java.util.Map;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClients;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

/** Vendor-specific behavior; the shared siteverify handling is covered by TurnstileVerifierTest. */
class HCaptchaVerifierTest {

  @RegisterExtension
  static WireMockExtension wm =
      WireMockExtension.newInstance().options(wireMockConfig().dynamicPort()).build();

  static final CloseableHttpClient client = HttpClients.createDefault();
  static final VendorConfig CONFIG =
      new VendorConfig("hcaptcha", Map.of("site-key", "site", "secret", "s3cret"));
  static final VerificationRequest REQUEST =
      VerificationRequest.builder().token("tok").remoteIp("192.0.2.1").build();

  @AfterAll
  static void closeClient() throws Exception {
    client.close();
  }

  VerificationResult verify(String json) {
    wm.stubFor(post(urlEqualTo("/siteverify")).willReturn(okJson(json)));
    return new HCaptchaVerifier(
            new VendorHttp(() -> client, Duration.ofSeconds(2)), wm.baseUrl() + "/siteverify")
        .verify(CONFIG, REQUEST);
  }

  @Test
  void freeTierHasNoScore() {
    VerificationResult r =
        verify(
            """
            {"success":true,"challenge_ts":"2026-10-27T12:00:00.000000Z","hostname":"login.test"}""");
    assertEquals(VerificationStatus.VALID, r.getStatus());
    assertNull(r.getScore());
    assertNull(r.getAction());
    wm.verify(
        postRequestedFor(urlEqualTo("/siteverify"))
            .withRequestBody(containing("secret=s3cret"))
            .withRequestBody(containing("response=tok"))
            .withRequestBody(containing("sitekey=site")));
  }

  @Test
  void enterpriseRiskScoreIsInverted() {
    assertEquals(0.75, verify("{\"success\":true,\"score\":0.25}").getScore(), 1e-9);
    assertEquals(0.0, verify("{\"success\":true,\"score\":1.5}").getScore());
  }

  @Test
  void errorCodes() {
    assertEquals(
        VerificationStatus.MISCONFIGURED,
        verify("{\"success\":false,\"error-codes\":[\"sitekey-secret-mismatch\"]}").getStatus());
    assertEquals(
        VerificationStatus.INVALID,
        verify("{\"success\":false,\"error-codes\":[\"already-seen-response\"]}").getStatus());
    assertEquals(
        VerificationStatus.MISSING,
        verify("{\"success\":false,\"error-codes\":[\"missing-input-response\"]}").getStatus());
  }
}
