package io.phasetwo.keycloak.botprotection.auth;

import com.google.auto.service.AutoService;
import java.util.List;
import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

/** Factory for {@link SendThrottleAuthenticator}. */
@AutoService(AuthenticatorFactory.class)
public class SendThrottleAuthenticatorFactory implements AuthenticatorFactory {

  public static final String PROVIDER_ID = "ext-bp-send-throttle";

  private static final SendThrottleAuthenticator SINGLETON = new SendThrottleAuthenticator();
  private static final Requirement[] REQUIREMENT_CHOICES = {
    Requirement.REQUIRED, Requirement.DISABLED
  };

  @Override
  public Authenticator create(KeycloakSession session) {
    return SINGLETON;
  }

  @Override
  public String getId() {
    return PROVIDER_ID;
  }

  @Override
  public String getDisplayType() {
    return "Email Send Throttle";
  }

  @Override
  public String getHelpText() {
    return "Limits email sends per user and per client IP. Place immediately before the step that"
        + " sends email, e.g. Send Reset Email. A throttled request shows the usual \"email sent\""
        + " message and sends nothing.";
  }

  @Override
  public String getReferenceCategory() {
    return null;
  }

  @Override
  public boolean isConfigurable() {
    return true;
  }

  @Override
  public Requirement[] getRequirementChoices() {
    return REQUIREMENT_CHOICES;
  }

  @Override
  public boolean isUserSetupAllowed() {
    return false;
  }

  @Override
  public List<ProviderConfigProperty> getConfigProperties() {
    return SendThrottleAuthenticator.properties();
  }

  @Override
  public void init(Config.Scope config) {}

  @Override
  public void postInit(KeycloakSessionFactory factory) {}

  @Override
  public void close() {}
}
