package io.phasetwo.keycloak.botprotection.verifier.recaptcha;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.equalToJson;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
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
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClients;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

class RecaptchaEnterpriseVerifierTest {

  @RegisterExtension
  static WireMockExtension wm =
      WireMockExtension.newInstance().options(wireMockConfig().dynamicPort()).build();

  static final CloseableHttpClient client = HttpClients.createDefault();
  static final String PATH = "/v1/projects/proj/assessments";
  static final VendorConfig CONFIG =
      new VendorConfig(
          "recaptcha-enterprise",
          Map.of("site-key", "site", "project-id", "proj", "api-key", "k3y"));
  static final VerificationRequest REQUEST =
      VerificationRequest.builder()
          .token("tok")
          .expectedAction("login")
          .remoteIp("192.0.2.1")
          .build();

  @AfterAll
  static void closeClient() throws Exception {
    client.close();
  }

  RecaptchaEnterpriseVerifier verifier() {
    return new RecaptchaEnterpriseVerifier(
        new VendorHttp(() -> client, Duration.ofSeconds(2)), wm.baseUrl() + "/");
  }

  VerificationResult respond(int status, String body) {
    wm.stubFor(
        post(urlPathEqualTo(PATH))
            .willReturn(aResponse().withStatus(status).withBody(body == null ? "" : body)));
    return verifier().verify(CONFIG, REQUEST);
  }

  @Test
  void validTokenCarriesScoreAndDetails() {
    wm.stubFor(
        post(urlPathEqualTo(PATH))
            .willReturn(
                okJson(
                    """
                    {"tokenProperties":{"valid":true,"hostname":"login.test","action":"login",
                      "createTime":"2026-10-27T12:00:00.5Z"},
                     "riskAnalysis":{"score":0.3,"reasons":["AUTOMATION"]}}""")));
    VerificationResult r = verifier().verify(CONFIG, REQUEST);
    assertEquals(VerificationStatus.VALID, r.getStatus());
    assertEquals(0.3, r.getScore());
    assertEquals("login", r.getAction());
    assertEquals("login.test", r.getHostname());
    assertEquals(Instant.parse("2026-10-27T12:00:00.5Z"), r.getChallengeTimestamp());
    assertEquals(List.of("AUTOMATION"), r.getVendorErrorCodes());
    wm.verify(
        postRequestedFor(urlPathEqualTo(PATH))
            .withQueryParam("key", equalTo("k3y"))
            .withRequestBody(
                equalToJson(
                    """
                    {"event":{"token":"tok","siteKey":"site","expectedAction":"login",
                      "userIpAddress":"192.0.2.1"}}""")));
  }

  @Test
  void invalidTokenIsInvalid() {
    VerificationResult r =
        respond(200, "{\"tokenProperties\":{\"valid\":false,\"invalidReason\":\"EXPIRED\"}}");
    assertEquals(VerificationStatus.INVALID, r.getStatus());
    assertEquals(List.of("EXPIRED"), r.getVendorErrorCodes());
    assertNull(r.getScore());
  }

  @Test
  void missingReasonIsMissing() {
    assertEquals(
        VerificationStatus.MISSING,
        respond(200, "{\"tokenProperties\":{\"valid\":false,\"invalidReason\":\"MISSING\"}}")
            .getStatus());
  }

  @Test
  void rejectedCredentialsAreMisconfigured() {
    assertEquals(VerificationStatus.MISCONFIGURED, respond(403, "{}").getStatus());
    assertEquals(VerificationStatus.MISCONFIGURED, respond(400, "{}").getStatus());
  }

  @Test
  void rateLimitAndServerErrorsAreError() {
    assertEquals(VerificationStatus.ERROR, respond(429, "{}").getStatus());
    assertEquals(VerificationStatus.ERROR, respond(500, "{}").getStatus());
  }

  @Test
  void bodyWithoutTokenPropertiesIsError() {
    assertEquals(VerificationStatus.ERROR, respond(200, "{}").getStatus());
  }

  @Test
  void incompleteConfigIsMisconfiguredWithoutCallingVendor() {
    VendorConfig noKey =
        new VendorConfig("recaptcha-enterprise", Map.of("site-key", "s", "project-id", "p"));
    assertEquals(VerificationStatus.MISCONFIGURED, verifier().verify(noKey, REQUEST).getStatus());
    assertEquals(0, wm.getAllServeEvents().size());
  }

  @Test
  void widgetScriptRendersWithSiteKey() {
    assertEquals(
        "https://www.google.com/recaptcha/enterprise.js?render=site",
        verifier().widget(CONFIG, "login").getScriptUrl());
  }
}
