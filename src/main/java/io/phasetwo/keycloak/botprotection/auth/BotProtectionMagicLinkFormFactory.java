package io.phasetwo.keycloak.botprotection.auth;

import com.google.auto.service.AutoService;
import java.util.ArrayList;
import java.util.List;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

/**
 * Factory for {@link BotProtectionMagicLinkForm}.
 *
 * <p>The wrapped form belongs to the separate keycloak-magic-link extension. It is looked up by
 * provider id at runtime, so neither extension depends on the other. This factory is always
 * registered; when magic-link is not installed, the step fails closed ({@link UnavailableStep}) and
 * the startup check logs a warning for each realm that uses it.
 */
@JBossLog
@AutoService(AuthenticatorFactory.class)
public class BotProtectionMagicLinkFormFactory implements AuthenticatorFactory {

  public static final String PROVIDER_ID = "ext-bp-magic-link-form";

  /** The keycloak-magic-link extension's Magic Link form. */
  public static final String UPSTREAM_ID = "ext-magic-form";

  private static final Requirement[] REQUIREMENT_CHOICES = {
    Requirement.REQUIRED, Requirement.ALTERNATIVE, Requirement.DISABLED
  };

  private volatile AuthenticatorFactory upstream;

  private static AuthenticatorFactory upstream(KeycloakSessionFactory factory) {
    return (AuthenticatorFactory) factory.getProviderFactory(Authenticator.class, UPSTREAM_ID);
  }

  /**
   * Whether the keycloak-magic-link form is installed in this server.
   *
   * @param factory the session factory
   * @return true when {@value #UPSTREAM_ID} is registered
   */
  public static boolean upstreamInstalled(KeycloakSessionFactory factory) {
    return upstream(factory) != null;
  }

  @Override
  public Authenticator create(KeycloakSession session) {
    AuthenticatorFactory factory = upstream(session.getKeycloakSessionFactory());
    if (factory == null) return new UnavailableStep(PROVIDER_ID, UPSTREAM_ID);
    return new BotProtectionMagicLinkForm(factory.create(session));
  }

  @Override
  public String getId() {
    return PROVIDER_ID;
  }

  @Override
  public String getDisplayType() {
    return "Magic Link with CAPTCHA";
  }

  @Override
  public String getHelpText() {
    return "The keycloak-magic-link extension's Magic Link form with a CAPTCHA checked before the"
        + " user is looked up and the link is emailed. Use in place of Magic Link. Requires the"
        + " keycloak-magic-link extension and the realm's bot-protection vendor configuration;"
        + " fails closed without either.";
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

  /** The CAPTCHA settings, followed by the magic-link form's own settings when it is installed. */
  @Override
  public List<ProviderConfigProperty> getConfigProperties() {
    List<ProviderConfigProperty> properties =
        new ArrayList<>(ExecutionConfig.properties(BotProtectionMagicLinkForm.DEFAULT_ACTION));
    AuthenticatorFactory factory = upstream;
    if (factory != null && factory.getConfigProperties() != null) {
      properties.addAll(factory.getConfigProperties());
    }
    return properties;
  }

  @Override
  public void init(Config.Scope config) {}

  @Override
  public void postInit(KeycloakSessionFactory factory) {
    upstream = upstream(factory);
    if (upstream == null) {
      log.debugf(
          "%s is not installed; %s fails closed wherever it is used", UPSTREAM_ID, PROVIDER_ID);
    }
  }

  @Override
  public void close() {}
}
