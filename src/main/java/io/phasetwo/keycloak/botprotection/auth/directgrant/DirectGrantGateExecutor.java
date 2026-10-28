package io.phasetwo.keycloak.botprotection.auth.directgrant;

import com.fasterxml.jackson.annotation.JsonProperty;
import io.phasetwo.keycloak.botprotection.metrics.BotProtectionMetrics;
import java.util.ArrayList;
import java.util.List;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.OAuthErrorException;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.representations.idm.ClientPolicyExecutorConfigurationRepresentation;
import org.keycloak.services.clientpolicy.ClientPolicyContext;
import org.keycloak.services.clientpolicy.ClientPolicyEvent;
import org.keycloak.services.clientpolicy.ClientPolicyException;
import org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProvider;

/**
 * Client-policy executor that gates the resource owner password credentials grant. Keycloak raises
 * the {@code RESOURCE_OWNER_PASSWORD_CREDENTIALS_REQUEST} event after client authentication and
 * before the direct-grant flow runs (checked on 26.0 and current 26.x), so a denied request never
 * reaches a user lookup or password hash, whatever flow the client overrides to.
 *
 * <p>A request passes only when it matches every list that is set: the client allowlist and the
 * source CIDRs. With neither set, every password grant is denied.
 */
@JBossLog
public class DirectGrantGateExecutor
    implements ClientPolicyExecutorProvider<DirectGrantGateExecutor.Configuration> {

  /** Error description returned to the caller and recorded on the event. */
  public static final String DENIED = "direct_grant_denied";

  private final KeycloakSession session;
  private Configuration configuration = new Configuration();
  private List<Cidr> cidrs = List.of();

  public DirectGrantGateExecutor(KeycloakSession session) {
    this.session = session;
  }

  @Override
  public void setupConfiguration(Configuration config) {
    this.configuration = config == null ? new Configuration() : config;
    List<Cidr> parsed = new ArrayList<>();
    for (String range : nonNull(configuration.allowedCidrs)) {
      try {
        parsed.add(Cidr.parse(range));
      } catch (IllegalArgumentException e) {
        // validateConfig rejects these on save; an entry that slipped through matches nothing.
        log.warnf("Ignoring invalid CIDR in %s: %s", getProviderId(), range);
      }
    }
    this.cidrs = parsed;
  }

  @Override
  public Class<Configuration> getExecutorConfigurationClass() {
    return Configuration.class;
  }

  @Override
  public String getProviderId() {
    return DirectGrantGateExecutorFactory.PROVIDER_ID;
  }

  @Override
  public void executeOnEvent(ClientPolicyContext context) throws ClientPolicyException {
    if (context.getEvent() != ClientPolicyEvent.RESOURCE_OWNER_PASSWORD_CREDENTIALS_REQUEST) return;
    ClientModel client = session.getContext().getClient();
    String clientId = client == null ? null : client.getClientId();
    String ip = session.getContext().getConnection().getRemoteAddr();
    String reason = denial(clientId, ip);
    if (reason == null) return;
    String realm = session.getContext().getRealm().getName();
    BotProtectionMetrics.get()
        .directGrantDenied(realm, "client_policy", reason, configuration.isMonitor());
    if (configuration.isMonitor()) {
      log.infof(
          "Direct grant would be denied (%s) in realm %s: client %s from %s",
          reason, realm, clientId, ip);
      return;
    }
    log.debugf("Direct grant denied (%s) in realm %s: client %s", reason, realm, clientId);
    throw new ClientPolicyException(OAuthErrorException.UNAUTHORIZED_CLIENT, DENIED);
  }

  /** Returns why the request is denied ({@code deny}, {@code client}, {@code ip}), or null. */
  String denial(String clientId, String ip) {
    List<String> clients = nonNull(configuration.allowedClients);
    List<String> ranges = nonNull(configuration.allowedCidrs);
    if (clients.isEmpty() && ranges.isEmpty()) return "deny";
    if (!clients.isEmpty() && (clientId == null || !clients.contains(clientId))) return "client";
    if (!ranges.isEmpty() && cidrs.stream().noneMatch(c -> c.contains(ip))) return "ip";
    return null;
  }

  private static List<String> nonNull(List<String> values) {
    if (values == null) return List.of();
    return values.stream().filter(v -> v != null && !v.isBlank()).map(String::trim).toList();
  }

  /** The executor's configuration as stored in the realm's client profile. */
  public static class Configuration extends ClientPolicyExecutorConfigurationRepresentation {

    @JsonProperty(DirectGrantGateExecutorFactory.MODE)
    protected String mode;

    @JsonProperty(DirectGrantGateExecutorFactory.ALLOWED_CLIENTS)
    protected List<String> allowedClients;

    @JsonProperty(DirectGrantGateExecutorFactory.ALLOWED_CIDRS)
    protected List<String> allowedCidrs;

    public String getMode() {
      return mode;
    }

    public void setMode(String mode) {
      this.mode = mode;
    }

    public List<String> getAllowedClients() {
      return allowedClients;
    }

    public void setAllowedClients(List<String> allowedClients) {
      this.allowedClients = allowedClients;
    }

    public List<String> getAllowedCidrs() {
      return allowedCidrs;
    }

    public void setAllowedCidrs(List<String> allowedCidrs) {
      this.allowedCidrs = allowedCidrs;
    }

    boolean isMonitor() {
      return "monitor".equalsIgnoreCase(mode);
    }

    @Override
    public boolean validateConfig() {
      if (mode != null && !mode.isBlank() && !"enforce".equalsIgnoreCase(mode) && !isMonitor()) {
        return false;
      }
      try {
        nonNull(allowedCidrs).forEach(Cidr::parse);
        return true;
      } catch (IllegalArgumentException e) {
        return false;
      }
    }
  }
}
