package io.phasetwo.keycloak.botprotection.verifier.turnstile;

import com.fasterxml.jackson.databind.JsonNode;
import io.phasetwo.keycloak.botprotection.verifier.CaptchaVerifierProvider;
import io.phasetwo.keycloak.botprotection.verifier.VendorConfig;
import io.phasetwo.keycloak.botprotection.verifier.VerificationRequest;
import io.phasetwo.keycloak.botprotection.verifier.VerificationResult;
import io.phasetwo.keycloak.botprotection.verifier.VerificationStatus;
import io.phasetwo.keycloak.botprotection.verifier.WidgetSpec;
import io.phasetwo.keycloak.botprotection.verifier.http.VendorHttp;
import java.io.IOException;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.util.JsonSerialization;

/**
 * Cloudflare Turnstile. Calls the siteverify endpoint; Turnstile gives no score, so a valid token
 * has a null score.
 */
@JBossLog
public class TurnstileVerifier implements CaptchaVerifierProvider {

  public static final String VENDOR = "turnstile";
  public static final String DEFAULT_SITEVERIFY_URL =
      "https://challenges.cloudflare.com/turnstile/v0/siteverify";
  static final String SCRIPT_URL = "https://challenges.cloudflare.com/turnstile/v0/api.js";
  static final String FIELD_NAME = "cf-turnstile-response";
  static final String ORIGIN = "https://challenges.cloudflare.com";

  static final String CONF_SITE_KEY = "site-key";
  static final String CONF_SECRET = "secret";

  private final VendorHttp http;
  private final String siteverifyUrl;

  public TurnstileVerifier(VendorHttp http, String siteverifyUrl) {
    this.http = http;
    this.siteverifyUrl = siteverifyUrl;
  }

  @Override
  public String vendor() {
    return VENDOR;
  }

  @Override
  public WidgetSpec widget(VendorConfig config, String action) {
    return WidgetSpec.builder()
        .vendor(VENDOR)
        .siteKey(config.get(CONF_SITE_KEY))
        .action(action)
        .scriptUrl(SCRIPT_URL)
        .fieldName(FIELD_NAME)
        .cspOrigins(List.of(ORIGIN))
        .build();
  }

  @Override
  public List<String> validate(VendorConfig config) {
    List<String> problems = new ArrayList<>();
    if (config.get(CONF_SITE_KEY) == null) problems.add("Turnstile requires site-key");
    if (config.get(CONF_SECRET) == null) problems.add("Turnstile requires secret");
    return problems;
  }

  @Override
  public VerificationResult verify(VendorConfig config, VerificationRequest request) {
    long start = System.nanoTime();
    if (!validate(config).isEmpty()) {
      return VerificationResult.builder()
          .status(VerificationStatus.MISCONFIGURED)
          .latencyMillis(elapsedMillis(start))
          .build();
    }
    if (request.getToken() == null || request.getToken().isBlank()) {
      return VerificationResult.builder()
          .status(VerificationStatus.MISSING)
          .latencyMillis(elapsedMillis(start))
          .build();
    }

    Map<String, String> params = new LinkedHashMap<>();
    params.put("secret", config.get(CONF_SECRET));
    params.put("response", request.getToken());
    params.put("remoteip", request.getRemoteIp());
    params.put("idempotency_key", request.getRequestId());

    VendorHttp.Response response;
    try {
      response = http.postForm(siteverifyUrl, params);
    } catch (IOException e) {
      log.warnf(e, "Turnstile siteverify call failed");
      return VerificationResult.builder()
          .status(VerificationStatus.ERROR)
          .latencyMillis(elapsedMillis(start))
          .build();
    }
    if (response.status() == 429 || response.status() >= 500) {
      log.warnf("Turnstile siteverify returned HTTP %d", response.status());
      return VerificationResult.builder()
          .status(VerificationStatus.ERROR)
          .latencyMillis(elapsedMillis(start))
          .build();
    }

    JsonNode body;
    try {
      body = JsonSerialization.mapper.readTree(response.body());
    } catch (IOException e) {
      log.warnf("Turnstile siteverify returned unparseable body (HTTP %d)", response.status());
      return VerificationResult.builder()
          .status(VerificationStatus.ERROR)
          .latencyMillis(elapsedMillis(start))
          .build();
    }
    if (body == null || !body.isObject()) {
      log.warnf("Turnstile siteverify returned unexpected body (HTTP %d)", response.status());
      return VerificationResult.builder()
          .status(VerificationStatus.ERROR)
          .latencyMillis(elapsedMillis(start))
          .build();
    }

    List<String> codes = new ArrayList<>();
    body.path("error-codes").forEach(c -> codes.add(c.asText()));
    VerificationStatus status =
        body.path("success").asBoolean(false) ? VerificationStatus.VALID : classify(codes);
    if (status == VerificationStatus.MISCONFIGURED || status == VerificationStatus.ERROR) {
      log.warnf("Turnstile siteverify rejected the request: %s", codes);
    }
    return VerificationResult.builder()
        .status(status)
        .latencyMillis(elapsedMillis(start))
        .action(text(body, "action"))
        .hostname(text(body, "hostname"))
        .challengeTimestamp(instant(text(body, "challenge_ts")))
        .vendorErrorCodes(codes)
        .build();
  }

  static VerificationStatus classify(List<String> codes) {
    if (codes.contains("missing-input-secret") || codes.contains("invalid-input-secret")) {
      return VerificationStatus.MISCONFIGURED;
    }
    if (codes.contains("internal-error")) return VerificationStatus.ERROR;
    if (codes.contains("missing-input-response")) return VerificationStatus.MISSING;
    // invalid-input-response, timeout-or-duplicate, bad-request, and anything new
    return VerificationStatus.INVALID;
  }

  private static long elapsedMillis(long startNanos) {
    return (System.nanoTime() - startNanos) / 1_000_000;
  }

  private static String text(JsonNode node, String field) {
    JsonNode v = node.get(field);
    return v == null || v.isNull() || v.asText().isEmpty() ? null : v.asText();
  }

  private static Instant instant(String value) {
    if (value == null) return null;
    try {
      return Instant.parse(value);
    } catch (DateTimeParseException e) {
      return null;
    }
  }

  @Override
  public void close() {}
}
