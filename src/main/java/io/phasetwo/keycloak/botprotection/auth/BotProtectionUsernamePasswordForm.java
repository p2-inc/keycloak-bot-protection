package io.phasetwo.keycloak.botprotection.auth;

import org.keycloak.authentication.Authenticator;

/** Keycloak's username/password form with a CAPTCHA verified before the password. */
public class BotProtectionUsernamePasswordForm extends AbstractCaptchaForm {

  static final String DEFAULT_ACTION = "login";

  public BotProtectionUsernamePasswordForm(Authenticator delegate) {
    super(delegate, DEFAULT_ACTION);
  }
}
