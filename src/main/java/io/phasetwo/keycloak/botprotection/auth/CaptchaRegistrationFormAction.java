package io.phasetwo.keycloak.botprotection.auth;

import io.phasetwo.keycloak.botprotection.policy.Decision;
import io.phasetwo.keycloak.botprotection.policy.Reason;
import io.phasetwo.keycloak.botprotection.policy.Verdict;
import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import java.util.List;
import org.keycloak.authentication.FormAction;
import org.keycloak.authentication.FormContext;
import org.keycloak.authentication.ValidationContext;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.FormMessage;

/**
 * CAPTCHA on the registration form. A blocked submission shows only our error, hiding what the
 * other form actions found (such as "username already exists"), and no user is created.
 *
 * <p>When the flow already identified a user, both the widget and the check are skipped, so the
 * page and the validation always agree.
 */
public class CaptchaRegistrationFormAction implements FormAction {

  static final String DEFAULT_ACTION = "register";

  @Override
  public void buildPage(FormContext context, LoginFormsProvider form) {
    if (context.getUser() != null) return;
    gate(context).prepare(form);
  }

  @Override
  public void validate(ValidationContext context) {
    if (context.getUser() != null) {
      context.success();
      return;
    }
    MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();
    CaptchaGate gate = gate(context);
    Verdict verdict = gate.verify(formData, context.getConnection().getRemoteAddr());
    gate.record(context.getEvent(), context.getAuthenticationSession(), verdict);
    if (verdict.decision() != Decision.BLOCK) {
      context.success();
      return;
    }
    String message =
        verdict.reason() == Reason.NOT_CONFIGURED
            ? CaptchaGate.MSG_NOT_CONFIGURED
            : CaptchaGate.MSG_FAILED;
    MultivaluedMap<String, String> redisplay = new MultivaluedHashMap<>(formData);
    redisplay.remove("password");
    redisplay.remove("password-confirm");
    context.error(verdict.reason().eventError());
    context.excludeOtherErrors();
    context.validationError(redisplay, List.of(new FormMessage(null, message)));
  }

  private static CaptchaGate gate(FormContext context) {
    return new CaptchaGate(
        context.getSession(), context.getRealm(), context.getAuthenticatorConfig(), DEFAULT_ACTION);
  }

  @Override
  public void success(FormContext context) {}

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
