package io.phasetwo.keycloak.botprotection.auth;

import com.google.auto.service.AutoService;
import java.util.List;
import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.credential.PasswordCredentialModel;
import org.keycloak.provider.ProviderConfigProperty;

/** Factory for {@link BotProtectionUsernamePasswordForm}. */
@AutoService(AuthenticatorFactory.class)
public class BotProtectionUsernamePasswordFormFactory implements AuthenticatorFactory {

  public static final String PROVIDER_ID = "ext-bp-username-password-form";

  /** Keycloak's own form, built by its factory so the running version's behavior is kept. */
  static final String UPSTREAM_ID = "auth-username-password-form";

  private static final Requirement[] REQUIREMENT_CHOICES = {Requirement.REQUIRED};

  @Override
  public Authenticator create(KeycloakSession session) {
    AuthenticatorFactory upstream =
        (AuthenticatorFactory)
            session
                .getKeycloakSessionFactory()
                .getProviderFactory(Authenticator.class, UPSTREAM_ID);
    return new BotProtectionUsernamePasswordForm(upstream.create(session));
  }

  @Override
  public String getId() {
    return PROVIDER_ID;
  }

  @Override
  public String getDisplayType() {
    return "Username Password Form with CAPTCHA";
  }

  @Override
  public String getHelpText() {
    return "Keycloak's username/password form with a CAPTCHA checked before the password. Use in"
        + " place of Username Password Form in the realm's default browser flow. Requires the"
        + " realm's bot-protection vendor configuration; fails closed without it.";
  }

  @Override
  public String getReferenceCategory() {
    return PasswordCredentialModel.TYPE;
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
    return ExecutionConfig.properties(BotProtectionUsernamePasswordForm.DEFAULT_ACTION);
  }

  @Override
  public void init(Config.Scope config) {}

  @Override
  public void postInit(KeycloakSessionFactory factory) {}

  @Override
  public void close() {}
}
