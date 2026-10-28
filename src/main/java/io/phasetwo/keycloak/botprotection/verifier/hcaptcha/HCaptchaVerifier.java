package io.phasetwo.keycloak.botprotection.verifier.hcaptcha;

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

/**
 * hCaptcha. The free tier gives no score; hCaptcha Enterprise returns a risk score (higher is more
 * likely a bot), which is inverted so that, as for every vendor, higher is more likely human.
 */
public class HCaptchaVerifier extends SiteverifyVerifier {

  public static final String VENDOR = "hcaptcha";
  public static final String DEFAULT_SITEVERIFY_URL = "https://api.hcaptcha.com/siteverify";
  static final String SCRIPT_URL = "https://js.hcaptcha.com/1/api.js";
  static final String FIELD_NAME = "h-captcha-response";
  static final List<String> ORIGINS = List.of("https://hcaptcha.com", "https://*.hcaptcha.com");

  public HCaptchaVerifier(VendorHttp http, String siteverifyUrl) {
    super(http, siteverifyUrl);
  }

  @Override
  public String vendor() {
    return VENDOR;
  }

  @Override
  protected String displayName() {
    return "hCaptcha";
  }

  @Override
  public WidgetSpec widget(VendorConfig config, String action) {
    return WidgetSpec.builder()
        .vendor(VENDOR)
        .siteKey(config.get(CONF_SITE_KEY))
        .action(action)
        .scriptUrl(SCRIPT_URL)
        .fieldName(FIELD_NAME)
        .cspOrigins(ORIGINS)
        .build();
  }

  @Override
  protected Map<String, String> params(VendorConfig config, VerificationRequest request) {
    Map<String, String> params = new LinkedHashMap<>();
    params.put("secret", config.get(CONF_SECRET));
    params.put("response", request.getToken());
    params.put("remoteip", request.getRemoteIp());
    // Makes hCaptcha reject tokens issued for another site key.
    params.put("sitekey", config.get(CONF_SITE_KEY));
    return params;
  }

  @Override
  protected VerificationStatus classify(List<String> codes) {
    if (codes.contains("missing-input-secret")
        || codes.contains("invalid-input-secret")
        || codes.contains("sitekey-secret-mismatch")) {
      return VerificationStatus.MISCONFIGURED;
    }
    if (codes.contains("missing-input-response")) return VerificationStatus.MISSING;
    // invalid-input-response, expired-input-response, already-seen-response, bad-request, ...
    return VerificationStatus.INVALID;
  }

  @Override
  protected Double score(JsonNode body) {
    JsonNode risk = body.get("score");
    if (risk == null || !risk.isNumber()) return null;
    return Math.max(0.0, Math.min(1.0, 1.0 - risk.asDouble()));
  }
}
