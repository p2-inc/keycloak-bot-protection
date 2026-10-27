package io.phasetwo.keycloak.botprotection.auth;

import io.phasetwo.keycloak.botprotection.policy.Decision;
import io.phasetwo.keycloak.botprotection.policy.Reason;
import io.phasetwo.keycloak.botprotection.policy.Verdict;
import jakarta.ws.rs.core.MultivaluedMap;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

/**
 * Keycloak's username/password form with a CAPTCHA verified before the password.
 *
 * <p>Rendering and password handling are delegated to the running server's own form, so passkey
 * conditional UI and other per-version behavior stay intact across 26.x. A blocked submission
 * re-renders the form with an error through {@code challenge}, which never counts toward brute-force
 * lockout, and no user is looked up.
 */
@JBossLog
public class BotProtectionUsernamePasswordForm implements Authenticator {

  static final String DEFAULT_ACTION = "login";

  private final Authenticator delegate;

  public BotProtectionUsernamePasswordForm(Authenticator delegate) {
    this.delegate = delegate;
  }

  @Override
  public void authenticate(AuthenticationFlowContext context) {
    CaptchaGate gate = new CaptchaGate(context, DEFAULT_ACTION);
    if (!gate.prepare(context.form())) {
      gate.notConfigured(context);
      return;
    }
    delegate.authenticate(context);
  }

  @Override
  public void action(AuthenticationFlowContext context) {
    MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();
    if (formData.containsKey("cancel") || isPasskeySubmission(formData)) {
      delegate.action(context);
      return;
    }

    CaptchaGate gate = new CaptchaGate(context, DEFAULT_ACTION);
    Verdict verdict = gate.verify(formData, context.getConnection().getRemoteAddr());
    gate.record(context, verdict);
    if (verdict.decision() != Decision.BLOCK) {
      delegate.action(context);
      return;
    }

    context.getEvent().error(verdict.reason().eventError());
    if (verdict.reason() == Reason.NOT_CONFIGURED) {
      gate.notConfigured(context);
      return;
    }
    context.form().setError(CaptchaGate.MSG_FAILED);
    gate.prepare(context.form());
    delegate.authenticate(context);
  }

  /**
   * A passkey (conditional UI) submission carries WebAuthn fields and no password, so there is
   * nothing to stuff and no password hash to pay for. Requiring the password to be absent keeps
   * servers whose form does not handle passkeys from being bypassed with a fake WebAuthn field.
   */
  static boolean isPasskeySubmission(MultivaluedMap<String, String> formData) {
    boolean webauthn = formData.containsKey("authenticatorData") || formData.containsKey("error");
    String password = formData.getFirst("password");
    return webauthn && (password == null || password.isEmpty());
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
