package io.phasetwo.keycloak.botprotection.verifier.siteverify;

import com.fasterxml.jackson.databind.JsonNode;
import io.phasetwo.keycloak.botprotection.verifier.CaptchaVerifierProvider;
import io.phasetwo.keycloak.botprotection.verifier.VendorConfig;
import io.phasetwo.keycloak.botprotection.verifier.VerificationRequest;
import io.phasetwo.keycloak.botprotection.verifier.VerificationResult;
import io.phasetwo.keycloak.botprotection.verifier.VerificationStatus;
import io.phasetwo.keycloak.botprotection.verifier.http.VendorHttp;
import java.io.IOException;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.util.JsonSerialization;

/**
 * Base for vendors with a "siteverify" API: a form POST of the secret and token that answers with
 * {@code success}, {@code error-codes}, {@code challenge_ts}, {@code hostname} and, for some, {@code
 * action} and a score. Turnstile, reCAPTCHA v3 and hCaptcha share it.
 */
@JBossLog
public abstract class SiteverifyVerifier implements CaptchaVerifierProvider {

  public static final String CONF_SITE_KEY = "site-key";
  public static final String CONF_SECRET = "secret";

  private final VendorHttp http;
  private final String siteverifyUrl;

  protected SiteverifyVerifier(VendorHttp http, String siteverifyUrl) {
    this.http = http;
    this.siteverifyUrl = siteverifyUrl;
  }

  /**
   * Returns the vendor's name for messages and logs.
   *
   * @return e.g. {@code Turnstile}
   */
  protected abstract String displayName();

  /**
   * Returns the form parameters to POST; null values are skipped.
   *
   * @param config the realm's vendor configuration, already validated
   * @param request the verification request, with a token
   * @return the form parameters
   */
  protected abstract Map<String, String> params(VendorConfig config, VerificationRequest request);

  /**
   * Maps the vendor's error codes on an unsuccessful response to a status.
   *
   * @param codes the {@code error-codes}
   * @return the status
   */
  protected abstract VerificationStatus classify(List<String> codes);

  /**
   * Returns the score normalized to 0.0 (bot) to 1.0 (human), or null when the response has none.
   *
   * @param body the response body
   * @return the score, or null
   */
  protected Double score(JsonNode body) {
    return null;
  }

  @Override
  public List<String> validate(VendorConfig config) {
    List<String> problems = new ArrayList<>();
    if (config.get(CONF_SITE_KEY) == null) problems.add(displayName() + " requires site-key");
    if (config.get(CONF_SECRET) == null) problems.add(displayName() + " requires secret");
    return problems;
  }

  @Override
  public VerificationResult verify(VendorConfig config, VerificationRequest request) {
    long start = System.nanoTime();
    if (!validate(config).isEmpty()) return status(VerificationStatus.MISCONFIGURED, start);
    if (request.getToken() == null || request.getToken().isBlank()) {
      return status(VerificationStatus.MISSING, start);
    }

    VendorHttp.Response response;
    try {
      response = http.postForm(siteverifyUrl, params(config, request));
    } catch (IOException e) {
      log.warnf(e, "%s siteverify call failed", displayName());
      return status(VerificationStatus.ERROR, start);
    }
    if (response.status() == 429 || response.status() >= 500) {
      log.warnf("%s siteverify returned HTTP %d", displayName(), response.status());
      return status(VerificationStatus.ERROR, start);
    }

    JsonNode body;
    try {
      body = JsonSerialization.mapper.readTree(response.body());
    } catch (IOException e) {
      body = null;
    }
    if (body == null || !body.isObject()) {
      log.warnf(
          "%s siteverify returned an unexpected body (HTTP %d)", displayName(), response.status());
      return status(VerificationStatus.ERROR, start);
    }

    List<String> codes = new ArrayList<>();
    body.path("error-codes").forEach(c -> codes.add(c.asText()));
    VerificationStatus status =
        body.path("success").asBoolean(false) ? VerificationStatus.VALID : classify(codes);
    if (status == VerificationStatus.MISCONFIGURED || status == VerificationStatus.ERROR) {
      log.warnf("%s siteverify rejected the request: %s", displayName(), codes);
    }
    return VerificationResult.builder()
        .status(status)
        .latencyMillis(elapsedMillis(start))
        .score(status == VerificationStatus.VALID ? score(body) : null)
        .action(text(body, "action"))
        .hostname(text(body, "hostname"))
        .challengeTimestamp(instant(text(body, "challenge_ts")))
        .vendorErrorCodes(codes)
        .build();
  }

  private static VerificationResult status(VerificationStatus status, long start) {
    return VerificationResult.builder().status(status).latencyMillis(elapsedMillis(start)).build();
  }

  private static long elapsedMillis(long startNanos) {
    return (System.nanoTime() - startNanos) / 1_000_000;
  }

  protected static String text(JsonNode node, String field) {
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
