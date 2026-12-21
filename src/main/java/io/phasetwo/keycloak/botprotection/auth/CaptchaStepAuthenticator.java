package io.phasetwo.keycloak.botprotection.auth;

import io.phasetwo.keycloak.botprotection.policy.Decision;
import io.phasetwo.keycloak.botprotection.policy.Reason;
import io.phasetwo.keycloak.botprotection.policy.Verdict;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

/**
 * A page that only asks for the CAPTCHA. Placed before steps whose own form we do not wrap: the
 * reset-credentials user chooser, an email-sending step (magic link, email OTP), the device-grant
 * verification flow.
 */
public class CaptchaStepAuthenticator implements Authenticator {

  static final String DEFAULT_ACTION = "verify";
  static final String TEMPLATE = "bp-captcha.ftl";

  @Override
  public void authenticate(AuthenticationFlowContext context) {
    CaptchaGate gate = new CaptchaGate(context, DEFAULT_ACTION);
    if (!gate.prepare(context.form())) {
      gate.notConfigured(context);
      return;
    }
    context.challenge(context.form().createForm(TEMPLATE));
  }

  @Override
  public void action(AuthenticationFlowContext context) {
    CaptchaGate gate = new CaptchaGate(context, DEFAULT_ACTION);
    Verdict verdict =
        gate.verify(
            context.getHttpRequest().getDecodedFormParameters(),
            context.getConnection().getRemoteAddr());
    gate.record(context, verdict);
    if (verdict.decision() != Decision.BLOCK) {
      MagicLinkPass.record(context.getAuthenticationSession(), null);
      context.success();
      return;
    }
    context.getEvent().error(verdict.reason().eventError());
    if (verdict.reason() == Reason.NOT_CONFIGURED) {
      gate.notConfigured(context);
      return;
    }
    context.form().setError(CaptchaGate.MSG_FAILED);
    gate.prepare(context.form());
    context.challenge(context.form().createForm(TEMPLATE));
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
  public void close() {}
}
