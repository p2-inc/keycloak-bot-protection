package io.phasetwo.keycloak.botprotection.auth;

import jakarta.ws.rs.core.MultivaluedMap;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.authenticators.browser.AbstractUsernameFormAuthenticator;
import org.keycloak.models.UserModel;

/**
 * The keycloak-magic-link extension's Magic Link form ({@code ext-magic-form}) with a CAPTCHA
 * verified before the user is looked up (or created) and the link is emailed.
 *
 * <p>The magic-link form skips its page and sends the email at once when an earlier step already
 * supplied the username. That is allowed once per CAPTCHA solve, for the username it was solved
 * for ({@link MagicLinkPass}): an earlier CAPTCHA step (for example Username Form with CAPTCHA)
 * leaves a one-time pass, and this step consumes it on render. Without a matching pass, as on a
 * refresh or after a later step changed the username, this step shows the username form with the
 * widget itself, so no email is sent without a fresh CAPTCHA.
 */
public class BotProtectionMagicLinkForm extends AbstractCaptchaForm {

  static final String DEFAULT_ACTION = "magic-link";

  public BotProtectionMagicLinkForm(Authenticator delegate) {
    super(delegate, DEFAULT_ACTION);
  }

  @Override
  public void authenticate(AuthenticationFlowContext context) {
    CaptchaGate gate = new CaptchaGate(context, DEFAULT_ACTION);
    // Unlike Keycloak's forms, the magic-link form acts (sends an email) on render when the user is
    // known, so a missing vendor configuration always fails closed here.
    if (!gate.prepare(context.form())) {
      gate.notConfigured(context);
      return;
    }
    String pass = MagicLinkPass.consume(context.getAuthenticationSession());
    if (wouldSkipForm(context)
        && !MagicLinkPass.covers(
            pass,
            context.getUser(),
            context
                .getAuthenticationSession()
                .getAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME))) {
      context.challenge(context.form().createLoginUsername());
      return;
    }
    delegate().authenticate(context);
  }

  /**
   * A passing submission lets the delegate send once; the pass the base class records is dropped
   * afterwards, so a refresh or a Resend needs a new CAPTCHA.
   */
  @Override
  public void action(AuthenticationFlowContext context) {
    try {
      super.action(context);
    } finally {
      MagicLinkPass.clear(context.getAuthenticationSession());
    }
  }

  /** The delegate would send the email on render here, so render the form directly. */
  @Override
  protected void rerender(AuthenticationFlowContext context) {
    if (wouldSkipForm(context)) {
      context.challenge(context.form().createLoginUsername());
      return;
    }
    delegate().authenticate(context);
  }

  /**
   * The magic-link page has no passkey sign-in or cancel button, and a submission without a
   * username falls back to the username of an earlier step, so every submission is checked.
   */
  @Override
  protected boolean bypassesCaptcha(MultivaluedMap<String, String> formData) {
    return false;
  }

  /**
   * Whether the magic-link form would skip its page and send right away: the flow already knows a
   * user with an email address, or an earlier step recorded an attempted username. This is broader
   * than the form's own test, which is the safe direction: at worst the page is shown.
   */
  static boolean wouldSkipForm(AuthenticationFlowContext context) {
    UserModel user = context.getUser();
    if (user != null && user.getEmail() != null) return true;
    String attempted =
        context
            .getAuthenticationSession()
            .getAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME);
    return attempted != null && !attempted.isBlank();
  }
}
