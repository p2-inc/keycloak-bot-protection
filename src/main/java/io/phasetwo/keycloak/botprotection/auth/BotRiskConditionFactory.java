package io.phasetwo.keycloak.botprotection.auth;

import com.google.auto.service.AutoService;
import java.util.List;
import org.keycloak.Config;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticator;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

/** Factory for {@link BotRiskCondition}. */
@AutoService(AuthenticatorFactory.class)
public class BotRiskConditionFactory implements ConditionalAuthenticatorFactory {

  public static final String PROVIDER_ID = "ext-condition-bot-risk";

  private static final Requirement[] REQUIREMENT_CHOICES = {
    Requirement.REQUIRED, Requirement.DISABLED
  };

  @Override
  public ConditionalAuthenticator getSingleton() {
    return BotRiskCondition.SINGLETON;
  }

  @Override
  public String getId() {
    return PROVIDER_ID;
  }

  @Override
  public String getDisplayType() {
    return "Condition - bot risk";
  }

  @Override
  public String getHelpText() {
    return "Matches when an earlier CAPTCHA step flagged this login or scored it low. Use it in a"
        + " conditional sub-flow around OTP to step risky logins up instead of blocking them.";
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
    return BotRiskCondition.properties();
  }

  @Override
  public void init(Config.Scope config) {}

  @Override
  public void postInit(KeycloakSessionFactory factory) {}

  @Override
  public void close() {}
}
