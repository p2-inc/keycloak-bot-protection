package io.phasetwo.keycloak.botprotection.verifier.turnstile;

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
 * Cloudflare Turnstile. Calls the siteverify endpoint; Turnstile gives no score, so a valid token
 * has a null score.
 */
public class TurnstileVerifier extends SiteverifyVerifier {

  public static final String VENDOR = "turnstile";
  public static final String DEFAULT_SITEVERIFY_URL =
      "https://challenges.cloudflare.com/turnstile/v0/siteverify";
  static final String SCRIPT_URL = "https://challenges.cloudflare.com/turnstile/v0/api.js";
  static final String FIELD_NAME = "cf-turnstile-response";
  static final String ORIGIN = "https://challenges.cloudflare.com";

  public TurnstileVerifier(VendorHttp http, String siteverifyUrl) {
    super(http, siteverifyUrl);
  }

  @Override
  public String vendor() {
    return VENDOR;
  }

  @Override
  protected String displayName() {
    return "Turnstile";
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
  protected Map<String, String> params(VendorConfig config, VerificationRequest request) {
    Map<String, String> params = new LinkedHashMap<>();
    params.put("secret", config.get(CONF_SECRET));
    params.put("response", request.getToken());
    params.put("remoteip", request.getRemoteIp());
    params.put("idempotency_key", request.getRequestId());
    return params;
  }

  @Override
  protected VerificationStatus classify(List<String> codes) {
    if (codes.contains("missing-input-secret") || codes.contains("invalid-input-secret")) {
      return VerificationStatus.MISCONFIGURED;
    }
    if (codes.contains("internal-error")) return VerificationStatus.ERROR;
    if (codes.contains("missing-input-response")) return VerificationStatus.MISSING;
    // invalid-input-response, timeout-or-duplicate, bad-request, and anything new
    return VerificationStatus.INVALID;
  }
}
