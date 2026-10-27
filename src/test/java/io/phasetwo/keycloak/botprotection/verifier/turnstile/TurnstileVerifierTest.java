package io.phasetwo.keycloak.botprotection.verifier.turnstile;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.containing;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.wireMockConfig;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.tomakehurst.wiremock.junit5.WireMockExtension;
import io.phasetwo.keycloak.botprotection.verifier.VendorConfig;
import io.phasetwo.keycloak.botprotection.verifier.VerificationRequest;
import io.phasetwo.keycloak.botprotection.verifier.VerificationResult;
import io.phasetwo.keycloak.botprotection.verifier.VerificationStatus;
import io.phasetwo.keycloak.botprotection.verifier.http.VendorHttp;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClients;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

class TurnstileVerifierTest {

  @RegisterExtension
  static WireMockExtension wm =
      WireMockExtension.newInstance().options(wireMockConfig().dynamicPort()).build();

  static final CloseableHttpClient client = HttpClients.createDefault();
  static final VendorConfig CONFIG =
      new VendorConfig("turnstile", Map.of("site-key", "site", "secret", "s3cret"));
  static final VerificationRequest REQUEST =
      VerificationRequest.builder().token("tok").remoteIp("192.0.2.1").requestId("rid").build();

  @AfterAll
  static void closeClient() throws Exception {
    client.close();
  }

  TurnstileVerifier verifier(Duration timeout) {
    return new TurnstileVerifier(
        new VendorHttp(() -> client, timeout), wm.baseUrl() + "/siteverify");
  }

  VerificationResult verify(String json) {
    wm.stubFor(post(urlEqualTo("/siteverify")).willReturn(okJson(json)));
    return verifier(Duration.ofSeconds(2)).verify(CONFIG, REQUEST);
  }

  @Test
  void successIsValidWithDetails() {
    VerificationResult r =
        verify(
            """
            {"success":true,"challenge_ts":"2026-10-27T12:00:00.123Z","hostname":"login.test",
             "action":"login","error-codes":[]}""");
    assertEquals(VerificationStatus.VALID, r.getStatus());
    assertEquals("login", r.getAction());
    assertEquals("login.test", r.getHostname());
    assertEquals(Instant.parse("2026-10-27T12:00:00.123Z"), r.getChallengeTimestamp());
    assertNull(r.getScore());
    wm.verify(
        postRequestedFor(urlEqualTo("/siteverify"))
            .withRequestBody(containing("secret=s3cret"))
            .withRequestBody(containing("response=tok"))
            .withRequestBody(containing("remoteip=192.0.2.1"))
            .withRequestBody(containing("idempotency_key=rid")));
  }

  @Test
  void invalidResponseIsInvalid() {
    VerificationResult r =
        verify("{\"success\":false,\"error-codes\":[\"invalid-input-response\"]}");
    assertEquals(VerificationStatus.INVALID, r.getStatus());
    assertEquals(List.of("invalid-input-response"), r.getVendorErrorCodes());
  }

  @Test
  void duplicateTokenIsInvalid() {
    assertEquals(
        VerificationStatus.INVALID,
        verify("{\"success\":false,\"error-codes\":[\"timeout-or-duplicate\"]}").getStatus());
  }

  @Test
  void badSecretIsMisconfigured() {
    assertEquals(
        VerificationStatus.MISCONFIGURED,
        verify("{\"success\":false,\"error-codes\":[\"invalid-input-secret\"]}").getStatus());
  }

  @Test
  void vendorInternalErrorIsError() {
    assertEquals(
        VerificationStatus.ERROR,
        verify("{\"success\":false,\"error-codes\":[\"internal-error\"]}").getStatus());
  }

  @Test
  void serverErrorIsError() {
    wm.stubFor(post(urlEqualTo("/siteverify")).willReturn(aResponse().withStatus(503)));
    assertEquals(
        VerificationStatus.ERROR,
        verifier(Duration.ofSeconds(2)).verify(CONFIG, REQUEST).getStatus());
  }

  @Test
  void unparseableBodyIsError() {
    wm.stubFor(
        post(urlEqualTo("/siteverify")).willReturn(aResponse().withStatus(200).withBody("<html>")));
    assertEquals(
        VerificationStatus.ERROR,
        verifier(Duration.ofSeconds(2)).verify(CONFIG, REQUEST).getStatus());
  }

  @Test
  void timeoutIsError() {
    wm.stubFor(
        post(urlEqualTo("/siteverify"))
            .willReturn(okJson("{\"success\":true}").withFixedDelay(1500)));
    VerificationResult r = verifier(Duration.ofMillis(200)).verify(CONFIG, REQUEST);
    assertEquals(VerificationStatus.ERROR, r.getStatus());
    assertTrue(r.getLatencyMillis() < 1500, "timed out early: " + r.getLatencyMillis());
  }

  @Test
  void missingTokenIsMissingWithoutCallingVendor() {
    VerificationRequest empty = VerificationRequest.builder().token(" ").build();
    assertEquals(
        VerificationStatus.MISSING,
        verifier(Duration.ofSeconds(2)).verify(CONFIG, empty).getStatus());
    assertEquals(0, wm.getAllServeEvents().size());
  }

  @Test
  void incompleteConfigIsMisconfiguredWithoutCallingVendor() {
    VendorConfig noSecret = new VendorConfig("turnstile", Map.of("site-key", "site"));
    assertEquals(
        VerificationStatus.MISCONFIGURED,
        verifier(Duration.ofSeconds(2)).verify(noSecret, REQUEST).getStatus());
    assertEquals(0, wm.getAllServeEvents().size());
  }

  @Test
  void validateListsMissingKeys() {
    assertEquals(
        2, verifier(Duration.ofSeconds(1)).validate(new VendorConfig("turnstile", null)).size());
  }
}
