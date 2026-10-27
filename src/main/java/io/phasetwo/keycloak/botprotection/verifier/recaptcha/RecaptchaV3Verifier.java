package io.phasetwo.keycloak.botprotection.verifier.recaptcha;

import com.fasterxml.jackson.databind.JsonNode;
import io.phasetwo.keycloak.botprotection.verifier.VendorConfig;
import io.phasetwo.keycloak.botprotection.verifier.VerificationRequest;
import io.phasetwo.keycloak.botprotection.verifier.VerificationStatus;
import io.phasetwo.keycloak.botprotection.verifier.WidgetSpec;
import io.phasetwo.keycloak.botprotection.verifier.http.VendorHttp;
import io.phasetwo.keycloak.botprotection.verifier.siteverify.SiteverifyVerifier;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** reCAPTCHA v3 score keys through the classic siteverify API. Scores are already 0.0 to 1.0. */
public class RecaptchaV3Verifier extends SiteverifyVerifier {

  public static final String VENDOR = "recaptcha-v3";
  public static final String DEFAULT_SITEVERIFY_URL =
      "https://www.google.com/recaptcha/api/siteverify";
  static final String SCRIPT_URL = "https://www.google.com/recaptcha/api.js";
  static final String FIELD_NAME = "g-recaptcha-response";

  public RecaptchaV3Verifier(VendorHttp http, String siteverifyUrl) {
    super(http, siteverifyUrl);
  }

  @Override
  public String vendor() {
    return VENDOR;
  }

  @Override
  protected String displayName() {
    return "reCAPTCHA v3";
  }

  @Override
  public WidgetSpec widget(VendorConfig config, String action) {
    return WidgetSpec.builder()
        .vendor(VENDOR)
        .siteKey(config.get(CONF_SITE_KEY))
        .action(action)
        .scriptUrl(SCRIPT_URL)
        .fieldName(FIELD_NAME)
        .cspOrigins(RecaptchaEnterpriseVerifier.ORIGINS)
        .build();
  }

  @Override
  protected Map<String, String> params(VendorConfig config, VerificationRequest request) {
    Map<String, String> params = new LinkedHashMap<>();
    params.put("secret", config.get(CONF_SECRET));
    params.put("response", request.getToken());
    params.put("remoteip", request.getRemoteIp());
    return params;
  }

  @Override
  protected VerificationStatus classify(List<String> codes) {
    if (codes.contains("missing-input-secret") || codes.contains("invalid-input-secret")) {
      return VerificationStatus.MISCONFIGURED;
    }
    if (codes.contains("missing-input-response")) return VerificationStatus.MISSING;
    // invalid-input-response, timeout-or-duplicate, bad-request, and anything new
    return VerificationStatus.INVALID;
  }

  @Override
  protected Double score(JsonNode body) {
    JsonNode score = body.get("score");
    return score == null || !score.isNumber() ? null : score.asDouble();
  }
}
