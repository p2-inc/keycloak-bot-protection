package io.phasetwo.keycloak.botprotection.auth.directgrant;

import com.google.auto.service.AutoService;
import java.util.List;
import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

/** Factory for {@link DirectGrantRoleGateAuthenticator}. */
@AutoService(AuthenticatorFactory.class)
public class DirectGrantRoleGateAuthenticatorFactory implements AuthenticatorFactory {

  public static final String PROVIDER_ID = "ext-direct-grant-role-gate";

  private static final DirectGrantRoleGateAuthenticator SINGLETON =
      new DirectGrantRoleGateAuthenticator();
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
    return "Direct Grant Role Gate";
  }

  @Override
  public String getHelpText() {
    return "Allows the password grant only for users holding a role. Place in the direct grant"
        + " flow after Username Validation and before Password.";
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
    return DirectGrantRoleGateAuthenticator.properties();
  }

  @Override
  public void init(Config.Scope config) {}

  @Override
  public void postInit(KeycloakSessionFactory factory) {}

  @Override
  public void close() {}
}
