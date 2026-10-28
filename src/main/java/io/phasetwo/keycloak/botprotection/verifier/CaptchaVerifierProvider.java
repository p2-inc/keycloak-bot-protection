package io.phasetwo.keycloak.botprotection.verifier;

import java.util.List;
import org.keycloak.provider.Provider;

/**
 * Talks to one CAPTCHA vendor and normalizes its answer. Implementations make no pass/fail
 * decision; that belongs to the verdict policy.
 */
public interface CaptchaVerifierProvider extends Provider {

  /**
   * Returns the vendor id, e.g. {@code turnstile}.
   *
   * @return the vendor id
   */
  String vendor();

  /**
   * Returns what the theme needs to render the widget.
   *
   * @param config the realm's vendor configuration
   * @param action the expected action name for this page
   * @return the widget specification
   */
  WidgetSpec widget(VendorConfig config, String action);

  /**
   * Verifies a token with the vendor. Never throws for vendor-side problems; returns {@link
   * VerificationStatus#ERROR} instead.
   *
   * @param config the realm's vendor configuration
   * @param request the token and expectations to verify
   * @return the normalized result
   */
  VerificationResult verify(VendorConfig config, VerificationRequest request);

  /**
   * Fills in values the vendor can generate itself, before the configuration is validated and
   * saved. ALTCHA generates its HMAC key here when none is given.
   *
   * @param config the proposed vendor configuration
   * @return the configuration to validate and save
   */
  default VendorConfig complete(VendorConfig config) {
    return config;
  }

  /**
   * Validates realm configuration before it is saved.
   *
   * @param config the proposed vendor configuration
   * @return problems found, empty when the configuration is usable
   */
  List<String> validate(VendorConfig config);
}
