package io.phasetwo.keycloak.botprotection.auth.directgrant;

import static io.phasetwo.keycloak.botprotection.BotProtection.DETAIL_MODE;
import static io.phasetwo.keycloak.botprotection.BotProtection.DETAIL_REASON;
import static io.phasetwo.keycloak.botprotection.BotProtection.DETAIL_WOULD_BLOCK;

import io.phasetwo.keycloak.botprotection.metrics.BotProtectionMetrics;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.util.List;
import java.util.Map;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.OAuthErrorException;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.common.Version;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RoleModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.representations.idm.OAuth2ErrorRepresentation;

/**
 * Lets only users holding a configured role through the direct-grant flow. Place it after Username
 * Validation and before Password, so a denied request costs a user lookup but no password hash.
 *
 * <p>A denial answers exactly as a wrong password does and does not count toward brute-force
 * lockout. A missing or unknown role fails closed in both modes.
 */
@JBossLog
public class DirectGrantRoleGateAuthenticator implements Authenticator {

  public static final String ROLE = "bp-role";
  public static final String MODE = "bp-mode";

  /**
   * Status Keycloak gives a wrong direct-grant password: 401 before 26.6, 400 from 26.6 (keycloak
   * issue 45812). A denial must match it so it reveals nothing about the account.
   */
  static final int WRONG_PASSWORD_STATUS = wrongPasswordStatus(Version.VERSION);

  @Override
  public void authenticate(AuthenticationFlowContext context) {
    Map<String, String> config = config(context.getAuthenticatorConfig());
    boolean monitor = "monitor".equalsIgnoreCase(config.get(MODE));
    RealmModel realm = context.getRealm();
    String roleName = config.get(ROLE);
    RoleModel role =
        roleName == null || roleName.isBlank()
            ? null
            : KeycloakModelUtils.getRoleFromString(realm, roleName.trim());
    if (role == null) {
      log.warnf(
          "%s in realm %s has no valid role configured (%s); denying",
          DirectGrantRoleGateAuthenticatorFactory.PROVIDER_ID, realm.getName(), roleName);
      BotProtectionMetrics.get()
          .directGrantDenied(realm.getName(), "role", "not_configured", false);
      context
          .getEvent()
          .detail(DETAIL_REASON, "not_configured")
          .error(DirectGrantGateExecutor.DENIED);
      context.forceChallenge(
          error(
              Response.Status.SERVICE_UNAVAILABLE.getStatusCode(),
              OAuthErrorException.SERVER_ERROR,
              "Direct grant is not configured"));
      return;
    }

    UserModel user = context.getUser();
    if (user != null && user.hasRole(role)) {
      context.success();
      return;
    }
    BotProtectionMetrics.get().directGrantDenied(realm.getName(), "role", "role", monitor);
    if (monitor) {
      context
          .getEvent()
          .detail(DETAIL_REASON, "role")
          .detail(DETAIL_MODE, "MONITOR")
          .detail(DETAIL_WOULD_BLOCK, "true");
      context.success();
      return;
    }
    if (user != null) context.getEvent().user(user);
    context
        .getEvent()
        .detail(DETAIL_REASON, "role")
        .detail(DETAIL_MODE, "ENFORCE")
        .error(DirectGrantGateExecutor.DENIED);
    // Same answer as a wrong password, and forceChallenge does not count as a failed login.
    context.forceChallenge(
        error(
            WRONG_PASSWORD_STATUS, OAuthErrorException.INVALID_GRANT, "Invalid user credentials"));
  }

  static int wrongPasswordStatus(String version) {
    try {
      String[] parts = version.split("[.-]");
      int major = Integer.parseInt(parts[0]);
      int minor = Integer.parseInt(parts[1]);
      return major < 26 || (major == 26 && minor < 6) ? 401 : 400;
    } catch (RuntimeException e) {
      return 400;
    }
  }

  private static Response error(int status, String error, String description) {
    return Response.status(status)
        .entity(new OAuth2ErrorRepresentation(error, description))
        .type(MediaType.APPLICATION_JSON_TYPE)
        .build();
  }

  private static Map<String, String> config(AuthenticatorConfigModel model) {
    return model != null && model.getConfig() != null ? model.getConfig() : Map.of();
  }

  static List<ProviderConfigProperty> properties() {
    ProviderConfigProperty role =
        new ProviderConfigProperty(
            ROLE,
            "Role",
            "Realm role, or client role as client-id.role, that a user needs to use the password"
                + " grant. Composite and group roles count.",
            ProviderConfigProperty.ROLE_TYPE,
            null);
    ProviderConfigProperty mode =
        new ProviderConfigProperty(
            MODE,
            "Mode",
            "enforce denies users without the role; monitor only records them.",
            ProviderConfigProperty.LIST_TYPE,
            "enforce");
    mode.setOptions(List.of("enforce", "monitor"));
    return List.of(role, mode);
  }

  @Override
  public void action(AuthenticationFlowContext context) {}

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
