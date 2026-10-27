package io.phasetwo.keycloak.botprotection.auth;

import com.google.auto.service.AutoService;
import java.util.List;
import org.keycloak.Config;
import org.keycloak.authentication.FormAction;
import org.keycloak.authentication.FormActionFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

/** Factory for {@link CaptchaRegistrationFormAction}. */
@AutoService(FormActionFactory.class)
public class CaptchaRegistrationFormActionFactory implements FormActionFactory {

  public static final String PROVIDER_ID = "ext-bp-registration";

  private static final CaptchaRegistrationFormAction SINGLETON =
      new CaptchaRegistrationFormAction();
  private static final Requirement[] REQUIREMENT_CHOICES = {
    Requirement.REQUIRED, Requirement.DISABLED
  };

  @Override
  public FormAction create(KeycloakSession session) {
    return SINGLETON;
  }

  @Override
  public String getId() {
    return PROVIDER_ID;
  }

  @Override
  public String getDisplayType() {
    return "CAPTCHA (bot protection)";
  }

  @Override
  public String getHelpText() {
    return "CAPTCHA on the registration form, verified before the account is created. Add it to"
        + " the registration form sub-flow, ideally first. Requires the realm's bot-protection"
        + " vendor configuration; fails closed without it.";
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
    return ExecutionConfig.properties(CaptchaRegistrationFormAction.DEFAULT_ACTION);
  }

  @Override
  public void init(Config.Scope config) {}

  @Override
  public void postInit(KeycloakSessionFactory factory) {}

  @Override
  public void close() {}
}
