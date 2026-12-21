package io.phasetwo.keycloak.botprotection.auth;

import io.phasetwo.keycloak.botprotection.policy.Decision;
import io.phasetwo.keycloak.botprotection.policy.Reason;
import io.phasetwo.keycloak.botprotection.policy.Verdict;
import jakarta.ws.rs.core.MultivaluedMap;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

/**
 * One of Keycloak's own login forms with a CAPTCHA verified before it runs.
 *
 * <p>Rendering and validation are delegated to the running server's form, built by its own factory,
 * so passkey conditional UI and other per-version behavior stay intact across 26.x. A blocked
 * submission re-renders the form with an error through {@code challenge}, which never counts toward
 * brute-force lockout, and the delegate (and with it any user lookup) never runs. Every submission
 * prepares the widget first, so a form the delegate re-renders after a failed attempt carries it.
 */
public abstract class AbstractCaptchaForm implements Authenticator {

  private final Authenticator delegate;
  private final String defaultAction;

  protected AbstractCaptchaForm(Authenticator delegate, String defaultAction) {
    this.delegate = delegate;
    this.defaultAction = defaultAction;
  }

  @Override
  public void authenticate(AuthenticationFlowContext context) {
    CaptchaGate gate = new CaptchaGate(context, defaultAction);
    // With a known user Keycloak's form may skip itself (re-authentication, or Choose User on the
    // return trip through an emailed link); let it decide, and fail closed at submission instead
    // of showing an error page for a form that never renders.
    if (!gate.prepare(context.form()) && context.getUser() == null) {
      gate.notConfigured(context);
      return;
    }
    delegate.authenticate(context);
  }

  @Override
  public void action(AuthenticationFlowContext context) {
    MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();
    CaptchaGate gate = new CaptchaGate(context, defaultAction);
    // The delegate re-renders its own form on a failed attempt (wrong password, unknown user,
    // failed passkey), and every rendered form needs the widget, or the next submission is
    // tokenless. A successful attempt redirects, and the widget attributes go unused.
    gate.prepare(context.form());
    if (bypassesCaptcha(formData)) {
      delegate.action(context);
      return;
    }

    Verdict verdict = gate.verify(formData, context.getConnection().getRemoteAddr());
    gate.record(context, verdict);
    if (verdict.decision() != Decision.BLOCK) {
      MagicLinkPass.record(context.getAuthenticationSession(), formData.getFirst("username"));
      delegate.action(context);
      return;
    }

    context.getEvent().error(verdict.reason().eventError());
    if (verdict.reason() == Reason.NOT_CONFIGURED) {
      gate.notConfigured(context);
      return;
    }
    context.form().setError(CaptchaGate.MSG_FAILED);
    rerender(context);
  }

  /**
   * Re-renders the form after a blocked submission, with the error already set on the form. By
   * default the delegate renders its own page.
   *
   * @param context the flow context
   */
  protected void rerender(AuthenticationFlowContext context) {
    delegate.authenticate(context);
  }

  /**
   * Returns the wrapped Keycloak form.
   *
   * @return the delegate
   */
  protected Authenticator delegate() {
    return delegate;
  }

  /**
   * Whether a submission goes to the delegate without a CAPTCHA check: by default a cancel or a
   * passkey submission, which carry no credentials to stuff. Forms with neither return false.
   *
   * @param formData the submitted form
   * @return true to skip the CAPTCHA for this submission
   */
  protected boolean bypassesCaptcha(MultivaluedMap<String, String> formData) {
    return formData.containsKey("cancel") || isPasskeySubmission(formData);
  }

  /**
   * A passkey (conditional UI) submission carries WebAuthn fields and neither a username nor a
   * password, so there is nothing to stuff or enumerate. Requiring both to be absent keeps servers
   * whose form does not handle passkeys from being bypassed with a fake WebAuthn field.
   */
  static boolean isPasskeySubmission(MultivaluedMap<String, String> formData) {
    boolean webauthn = formData.containsKey("authenticatorData") || formData.containsKey("error");
    return webauthn
        && isBlank(formData.getFirst("password"))
        && isBlank(formData.getFirst("username"));
  }

  private static boolean isBlank(String value) {
    return value == null || value.isEmpty();
  }

  @Override
  public boolean requiresUser() {
    return false;
  }

  @Override
  public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
    return true;
  }

  @Override
  public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {}

  @Override
  public void close() {
    delegate.close();
  }
}
