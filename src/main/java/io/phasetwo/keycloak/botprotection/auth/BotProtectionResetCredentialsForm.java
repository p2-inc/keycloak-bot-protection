package io.phasetwo.keycloak.botprotection.auth;

import jakarta.ws.rs.core.MultivaluedMap;
import org.keycloak.authentication.Authenticator;

/**
 * Keycloak's reset-credentials Choose User form (the forgot-password page) with a CAPTCHA verified
 * before the user is looked up, so the page cannot be scripted to trigger reset emails or to probe
 * for accounts.
 *
 * <p>Choose User skips its page when the user is already known (an SSO session, or the return trip
 * through the emailed link); the delegate decides that, as it does without the CAPTCHA.
 */
public class BotProtectionResetCredentialsForm extends AbstractCaptchaForm {

  static final String DEFAULT_ACTION = "reset";

  public BotProtectionResetCredentialsForm(Authenticator delegate) {
    super(delegate, DEFAULT_ACTION);
  }

  /**
   * The forgot-password page has no passkey sign-in and no cancel button, so every submission is
   * checked.
   */
  @Override
  protected boolean bypassesCaptcha(MultivaluedMap<String, String> formData) {
    return false;
  }
}
