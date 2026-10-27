package io.phasetwo.keycloak.botprotection.auth;

import org.keycloak.authentication.Authenticator;

/**
 * Keycloak's username-only form (username-first flows) with a CAPTCHA verified before the user is
 * looked up, which also limits account enumeration.
 */
public class BotProtectionUsernameForm extends AbstractCaptchaForm {

  static final String DEFAULT_ACTION = "username";

  public BotProtectionUsernameForm(Authenticator delegate) {
    super(delegate, DEFAULT_ACTION);
  }
}
