package io.phasetwo.keycloak.botprotection.auth;

import jakarta.ws.rs.core.Response;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

/**
 * Stands in for a wrapped form whose provider is not installed in this server. Every request fails
 * closed with a 503 page: nothing behind the step runs, and the attempt does not count toward
 * brute-force lockout.
 */
@JBossLog
public class UnavailableStep implements Authenticator {

  /** Event error for a request blocked because the wrapped provider is missing. */
  public static final String EVENT_ERROR = "upstream_not_installed";

  private final String stepId;
  private final String upstreamId;

  /**
   * Creates the stand-in.
   *
   * @param stepId this extension's provider id
   * @param upstreamId the provider id of the missing form
   */
  public UnavailableStep(String stepId, String upstreamId) {
    this.stepId = stepId;
    this.upstreamId = upstreamId;
  }

  @Override
  public void authenticate(AuthenticationFlowContext context) {
    block(context);
  }

  @Override
  public void action(AuthenticationFlowContext context) {
    block(context);
  }

  private void block(AuthenticationFlowContext context) {
    log.warnf(
        "Realm %s uses %s, but the %s provider it wraps is not installed; failing closed",
        context.getRealm().getName(), stepId, upstreamId);
    context.getEvent().error(EVENT_ERROR);
    Response page =
        context
            .form()
            .setError(CaptchaGate.MSG_NOT_CONFIGURED)
            .createErrorPage(Response.Status.SERVICE_UNAVAILABLE);
    context.challenge(page);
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
