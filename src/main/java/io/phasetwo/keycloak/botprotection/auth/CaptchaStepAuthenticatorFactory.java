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

/** Factory for {@link CaptchaStepAuthenticator}. */
@AutoService(AuthenticatorFactory.class)
public class CaptchaStepAuthenticatorFactory implements AuthenticatorFactory {

  public static final String PROVIDER_ID = "ext-bp-captcha-step";

  private static final CaptchaStepAuthenticator SINGLETON = new CaptchaStepAuthenticator();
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
    return "CAPTCHA Step";
  }

  @Override
  public String getHelpText() {
    return "A page that only asks for a CAPTCHA. Place it before a step whose form is not"
        + " protected, e.g. before Choose User in the reset-credentials flow or before a step"
        + " that sends email. Requires the realm's bot-protection vendor configuration; fails"
        + " closed without it.";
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
    return ExecutionConfig.properties(CaptchaStepAuthenticator.DEFAULT_ACTION);
  }

  @Override
  public void init(Config.Scope config) {}

  @Override
  public void postInit(KeycloakSessionFactory factory) {}

  @Override
  public void close() {}
}
