package io.phasetwo.keycloak.botprotection.config;

import static io.phasetwo.keycloak.botprotection.config.RealmVendorConfig.KEYS;
import static io.phasetwo.keycloak.botprotection.config.RealmVendorConfig.SECRET_MASK;
import static io.phasetwo.keycloak.botprotection.config.RealmVendorConfig.SENSITIVE;

import io.phasetwo.keycloak.botprotection.representation.BotProtectionConfigRepresentation;
import io.phasetwo.keycloak.botprotection.verifier.CaptchaVerifierProvider;
import io.phasetwo.keycloak.botprotection.verifier.VendorConfig;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.events.admin.OperationType;
import org.keycloak.events.admin.ResourceType;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.services.resources.admin.AdminEventBuilder;

/** Admin API for a realm's CAPTCHA vendor configuration. */
@JBossLog
public class BotProtectionAdminResource {

  private final KeycloakSession session;
  private final RealmModel realm;
  private final AdminAccess auth;
  private final AdminEventBuilder adminEvent;

  public BotProtectionAdminResource(
      KeycloakSession session, RealmModel realm, AdminAccess auth, AdminEventBuilder adminEvent) {
    this.session = session;
    this.realm = realm;
    this.auth = auth;
    this.adminEvent = adminEvent.resource(ResourceType.REALM);
  }

  /**
   * Returns the configuration with sensitive values masked. Vault references are shown as stored,
   * since they are not secrets themselves.
   *
   * @return the configuration
   */
  @GET
  @Path("config")
  @Produces(MediaType.APPLICATION_JSON)
  public BotProtectionConfigRepresentation getConfig() {
    auth.requireViewRealm();
    return masked(RealmVendorConfig.vendor(realm), RealmVendorConfig.stored(realm));
  }

  /**
   * Replaces the configuration. Keys left out are removed; a sensitive key sent back with the mask
   * value keeps its stored value. The result is validated by the vendor's verifier before saving.
   *
   * @param body the new configuration
   * @return 204, or 400 with an {@code errors} list
   */
  @PUT
  @Path("config")
  @Consumes(MediaType.APPLICATION_JSON)
  public Response putConfig(BotProtectionConfigRepresentation body) {
    auth.requireManageRealm();
    if (body == null || body.getVendor() == null || body.getVendor().isBlank()) {
      throw badRequest(List.of("vendor is required"));
    }
    String vendor = body.getVendor().trim();
    if (session
            .getKeycloakSessionFactory()
            .getProviderFactory(CaptchaVerifierProvider.class, vendor)
        == null) {
      throw badRequest(List.of("Unknown vendor: " + vendor));
    }

    Map<String, String> incoming = body.getConfig() == null ? Map.of() : body.getConfig();
    if (incoming.keySet().stream().anyMatch(RealmVendorConfig.LEGACY_KEYS::contains)) {
      throw badRequest(
          List.of(
              "hmac-key is no longer used: ALTCHA signs challenges with the realm's HS512 key"
                  + " (Realm settings, Keys); remove it from the request"));
    }
    List<String> unknown = new ArrayList<>();
    incoming.keySet().stream().filter(k -> !KEYS.contains(k)).forEach(k -> unknown.add(k));
    if (!unknown.isEmpty()) throw badRequest(List.of("Unknown keys: " + unknown));

    Map<String, String> stored = RealmVendorConfig.stored(realm);
    Map<String, String> merged = new LinkedHashMap<>();
    incoming.forEach(
        (key, value) -> {
          if (SENSITIVE.contains(key) && SECRET_MASK.equals(value)) {
            if (stored.containsKey(key)) merged.put(key, stored.get(key));
          } else if (value != null && !value.isBlank()) {
            merged.put(key, value.trim());
          }
        });

    CaptchaVerifierProvider verifier = session.getProvider(CaptchaVerifierProvider.class, vendor);
    Map<String, String> completed =
        new LinkedHashMap<>(verifier.complete(new VendorConfig(vendor, merged)).values());
    List<String> problems = new ArrayList<>(validateCommon(completed));
    problems.addAll(verifier.validate(new VendorConfig(vendor, completed)));
    if (!problems.isEmpty()) throw badRequest(problems);

    RealmVendorConfig.write(realm, vendor, completed);
    adminEvent
        .operation(OperationType.UPDATE)
        .resourcePath(session.getContext().getUri())
        .representation(masked(vendor, completed))
        .success();
    log.debugf("Updated bot-protection config for realm %s (vendor %s)", realm.getName(), vendor);
    return Response.noContent().build();
  }

  /**
   * Removes the configuration. Protected flows then fail closed until it is restored.
   *
   * @return 204
   */
  @DELETE
  @Path("config")
  public Response deleteConfig() {
    auth.requireManageRealm();
    RealmVendorConfig.clear(realm);
    adminEvent
        .operation(OperationType.DELETE)
        .resourcePath(session.getContext().getUri())
        .success();
    return Response.noContent().build();
  }

  static List<String> validateCommon(Map<String, String> values) {
    List<String> problems = new ArrayList<>();
    String sendIp = values.get("send-remote-ip");
    if (sendIp != null && !sendIp.equals("true") && !sendIp.equals("false")) {
      problems.add("send-remote-ip must be true or false");
    }
    return problems;
  }

  static BotProtectionConfigRepresentation masked(String vendor, Map<String, String> values) {
    Map<String, String> out = new LinkedHashMap<>();
    values.forEach(
        (key, value) ->
            out.put(
                key,
                SENSITIVE.contains(key) && !RealmVendorConfig.isVaultReference(value)
                    ? SECRET_MASK
                    : value));
    return BotProtectionConfigRepresentation.builder().vendor(vendor).config(out).build();
  }

  private static BadRequestException badRequest(List<String> errors) {
    return new BadRequestException(
        Response.status(Response.Status.BAD_REQUEST)
            .type(MediaType.APPLICATION_JSON)
            .entity(Map.of("errors", errors))
            .build());
  }
}
