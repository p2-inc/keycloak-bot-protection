package io.phasetwo.keycloak.botprotection.verifier.recaptcha;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.phasetwo.keycloak.botprotection.verifier.CaptchaVerifierProvider;
import io.phasetwo.keycloak.botprotection.verifier.VendorConfig;
import io.phasetwo.keycloak.botprotection.verifier.VerificationRequest;
import io.phasetwo.keycloak.botprotection.verifier.VerificationResult;
import io.phasetwo.keycloak.botprotection.verifier.VerificationStatus;
import io.phasetwo.keycloak.botprotection.verifier.WidgetSpec;
import io.phasetwo.keycloak.botprotection.verifier.http.VendorHttp;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.util.JsonSerialization;

/**
 * reCAPTCHA Enterprise, score-based keys. Creates an assessment through the REST API with an API
 * key. The request URL carries the key, so it is never logged.
 */
@JBossLog
public class RecaptchaEnterpriseVerifier implements CaptchaVerifierProvider {

  public static final String VENDOR = "recaptcha-enterprise";
  public static final String DEFAULT_BASE_URL = "https://recaptchaenterprise.googleapis.com";
  static final String SCRIPT_URL = "https://www.google.com/recaptcha/enterprise.js";
  static final String FIELD_NAME = "g-recaptcha-response";
  static final List<String> ORIGINS = List.of("https://www.google.com", "https://www.gstatic.com");

  static final String CONF_SITE_KEY = "site-key";
  static final String CONF_PROJECT_ID = "project-id";
  static final String CONF_API_KEY = "api-key";

  private final VendorHttp http;
  private final String baseUrl;

  public RecaptchaEnterpriseVerifier(VendorHttp http, String baseUrl) {
    this.http = http;
    this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
  }

  @Override
  public String vendor() {
    return VENDOR;
  }

  @Override
  public WidgetSpec widget(VendorConfig config, String action) {
    String siteKey = config.get(CONF_SITE_KEY);
    return WidgetSpec.builder()
        .vendor(VENDOR)
        .siteKey(siteKey)
        .action(action)
        .scriptUrl(SCRIPT_URL + "?render=" + encode(siteKey == null ? "" : siteKey))
        .fieldName(FIELD_NAME)
        .cspOrigins(ORIGINS)
        .build();
  }

  @Override
  public List<String> validate(VendorConfig config) {
    List<String> problems = new ArrayList<>();
    if (config.get(CONF_SITE_KEY) == null) problems.add("reCAPTCHA Enterprise requires site-key");
    if (config.get(CONF_PROJECT_ID) == null) {
      problems.add("reCAPTCHA Enterprise requires project-id");
    }
    if (config.get(CONF_API_KEY) == null) problems.add("reCAPTCHA Enterprise requires api-key");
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

    ObjectNode body = JsonSerialization.mapper.createObjectNode();
    ObjectNode event = body.putObject("event");
    event.put("token", request.getToken());
    event.put("siteKey", config.get(CONF_SITE_KEY));
    if (request.getExpectedAction() != null)
      event.put("expectedAction", request.getExpectedAction());
    if (request.getRemoteIp() != null) event.put("userIpAddress", request.getRemoteIp());
    String url =
        baseUrl
            + "/v1/projects/"
            + encode(config.get(CONF_PROJECT_ID))
            + "/assessments?key="
            + encode(config.get(CONF_API_KEY));

    VendorHttp.Response response;
    try {
      response = http.postJson(url, body.toString());
    } catch (IOException e) {
      // The exception message may contain the URL, and with it the API key.
      log.warnf("reCAPTCHA Enterprise assessment call failed: %s", e.getClass().getSimpleName());
      return VerificationResult.builder()
          .status(VerificationStatus.ERROR)
          .latencyMillis(elapsedMillis(start))
          .build();
    }
    int status = response.status();
    if (status == 429 || status >= 500) {
      log.warnf("reCAPTCHA Enterprise returned HTTP %d", status);
      return VerificationResult.builder()
          .status(VerificationStatus.ERROR)
          .latencyMillis(elapsedMillis(start))
          .build();
    }
    if (status == 400 || status == 401 || status == 403 || status == 404) {
      // Bad API key, API not enabled, unknown project or site key: our configuration, not the user.
      log.warnf("reCAPTCHA Enterprise rejected the configuration: HTTP %d", status);
      return VerificationResult.builder()
          .status(VerificationStatus.MISCONFIGURED)
          .latencyMillis(elapsedMillis(start))
          .build();
    }
    if (status != 200) {
      log.warnf("reCAPTCHA Enterprise returned unexpected HTTP %d", status);
      return VerificationResult.builder()
          .status(VerificationStatus.ERROR)
          .latencyMillis(elapsedMillis(start))
          .build();
    }

    JsonNode assessment;
    try {
      assessment = JsonSerialization.mapper.readTree(response.body());
    } catch (IOException e) {
      log.warnf("reCAPTCHA Enterprise returned an unparseable body");
      return VerificationResult.builder()
          .status(VerificationStatus.ERROR)
          .latencyMillis(elapsedMillis(start))
          .build();
    }
    JsonNode token = assessment == null ? null : assessment.get("tokenProperties");
    if (token == null || !token.isObject()) {
      log.warnf("reCAPTCHA Enterprise response has no tokenProperties");
      return VerificationResult.builder()
          .status(VerificationStatus.ERROR)
          .latencyMillis(elapsedMillis(start))
          .build();
    }

    List<String> codes = new ArrayList<>();
    VerificationStatus verification;
    Double score = null;
    if (token.path("valid").asBoolean(false)) {
      verification = VerificationStatus.VALID;
      JsonNode s = assessment.path("riskAnalysis").get("score");
      if (s != null && s.isNumber()) score = s.asDouble();
      assessment.path("riskAnalysis").path("reasons").forEach(r -> codes.add(r.asText()));
    } else {
      String reason = token.path("invalidReason").asText("UNKNOWN_INVALID_REASON");
      codes.add(reason);
      verification =
          "MISSING".equals(reason) ? VerificationStatus.MISSING : VerificationStatus.INVALID;
    }
    return VerificationResult.builder()
        .status(verification)
        .latencyMillis(elapsedMillis(start))
        .score(score)
        .action(text(token, "action"))
        .hostname(text(token, "hostname"))
        .challengeTimestamp(instant(text(token, "createTime")))
        .vendorErrorCodes(codes)
        .build();
  }

  private static long elapsedMillis(long startNanos) {
    return (System.nanoTime() - startNanos) / 1_000_000;
  }

  private static String encode(String value) {
    return URLEncoder.encode(value, StandardCharsets.UTF_8);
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
