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

/** Factory for {@link BotProtectionUsernameForm}. */
@AutoService(AuthenticatorFactory.class)
public class BotProtectionUsernameFormFactory implements AuthenticatorFactory {

  public static final String PROVIDER_ID = "ext-bp-username-form";

  /** Keycloak's own form, built by its factory so the running version's behavior is kept. */
  static final String UPSTREAM_ID = "auth-username-form";

  private static final Requirement[] REQUIREMENT_CHOICES = {Requirement.REQUIRED};

  @Override
  public Authenticator create(KeycloakSession session) {
    AuthenticatorFactory upstream =
        (AuthenticatorFactory)
            session
                .getKeycloakSessionFactory()
                .getProviderFactory(Authenticator.class, UPSTREAM_ID);
    return new BotProtectionUsernameForm(upstream.create(session));
  }

  @Override
  public String getId() {
    return PROVIDER_ID;
  }

  @Override
  public String getDisplayType() {
    return "Username Form with CAPTCHA";
  }

  @Override
  public String getHelpText() {
    return "Keycloak's username form with a CAPTCHA checked before the user is looked up. Use in"
        + " place of Username Form in a username-first browser flow. Requires the realm's"
        + " bot-protection vendor configuration; fails closed without it.";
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
    return ExecutionConfig.properties(BotProtectionUsernameForm.DEFAULT_ACTION);
  }

  @Override
  public void init(Config.Scope config) {}

  @Override
  public void postInit(KeycloakSessionFactory factory) {}

  @Override
  public void close() {}
}
