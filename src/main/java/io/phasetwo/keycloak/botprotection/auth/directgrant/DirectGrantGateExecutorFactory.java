package io.phasetwo.keycloak.botprotection.auth.directgrant;

import com.google.auto.service.AutoService;
import java.util.List;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProvider;
import org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProviderFactory;

/** Factory for {@link DirectGrantGateExecutor}. */
@AutoService(ClientPolicyExecutorProviderFactory.class)
public class DirectGrantGateExecutorFactory implements ClientPolicyExecutorProviderFactory {

  public static final String PROVIDER_ID = "ext-direct-grant-gate";

  public static final String MODE = "mode";
  public static final String ALLOWED_CLIENTS = "allowed-clients";
  public static final String ALLOWED_CIDRS = "allowed-cidrs";

  @Override
  public ClientPolicyExecutorProvider<?> create(KeycloakSession session) {
    return new DirectGrantGateExecutor(session);
  }

  @Override
  public String getId() {
    return PROVIDER_ID;
  }

  @Override
  public String getHelpText() {
    return "Gates the password grant before any user lookup or password check. A request passes"
        + " only when it matches every list that is set; with no lists set, every password grant"
        + " is denied. Use with a policy whose condition matches all clients.";
  }

  @Override
  public List<ProviderConfigProperty> getConfigProperties() {
    ProviderConfigProperty mode =
        new ProviderConfigProperty(
            MODE,
            "Mode",
            "enforce denies requests; monitor only logs what would be denied.",
            ProviderConfigProperty.LIST_TYPE,
            "enforce");
    mode.setOptions(List.of("enforce", "monitor"));
    return List.of(
        mode,
        new ProviderConfigProperty(
            ALLOWED_CLIENTS,
            "Allowed clients",
            "Client IDs that may use the password grant. Empty allows any client.",
            ProviderConfigProperty.MULTIVALUED_STRING_TYPE,
            null),
        new ProviderConfigProperty(
            ALLOWED_CIDRS,
            "Allowed source CIDRs",
            "Client IP ranges, e.g. 10.0.0.0/8 or 2001:db8::/32, that may use the password grant."
                + " Empty allows any address. The address is the one Keycloak sees after its"
                + " proxy settings.",
            ProviderConfigProperty.MULTIVALUED_STRING_TYPE,
            null));
  }

  @Override
  public void init(Config.Scope config) {}

  @Override
  public void postInit(KeycloakSessionFactory factory) {}

  @Override
  public void close() {}
}
