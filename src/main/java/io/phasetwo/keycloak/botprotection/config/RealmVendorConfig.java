package io.phasetwo.keycloak.botprotection.config;

import static io.phasetwo.keycloak.botprotection.BotProtection.CONFIG_PREFIX;
import static io.phasetwo.keycloak.botprotection.BotProtection.CONFIG_VENDOR;

import io.phasetwo.keycloak.botprotection.verifier.VendorConfig;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.vault.VaultStringSecret;

/**
 * Reads and writes a realm's vendor configuration, stored as realm attributes {@code
 * _providerConfig.bot-protection.<key>}.
 *
 * <p>Realm attributes are visible to anyone who can view the realm through Keycloak's own realm
 * API, so sensitive values may instead be vault references ({@code ${vault.<key>}}), resolved only
 * when a verifier needs them.
 */
public final class RealmVendorConfig {

  private RealmVendorConfig() {}

  /** Keys accepted besides {@code vendor}. Anything else is rejected on write. */
  public static final List<String> KEYS =
      List.of(
          "site-key",
          "secret",
          "project-id",
          "api-key",
          "hostnames",
          "send-remote-ip",
          "algorithm",
          "max-number",
          "expires-seconds",
          "challenge-rate-limit");

  /** Keys masked on read and resolved through the vault on use. */
  public static final Set<String> SENSITIVE = Set.of("secret", "api-key");

  /**
   * Keys no longer used, removed on every write and at startup. {@code hmac-key} held ALTCHA's
   * signing key in plain text; ALTCHA now signs with the realm's HS512 key.
   */
  public static final List<String> LEGACY_KEYS = List.of("hmac-key");

  public static final String SECRET_MASK = "**secret**";

  /**
   * Returns the configured vendor id.
   *
   * @param realm the realm
   * @return the vendor id, or null when none is configured
   */
  public static String vendor(RealmModel realm) {
    String v = realm.getAttribute(CONFIG_VENDOR);
    return v == null || v.isBlank() ? null : v.trim();
  }

  /**
   * Returns the stored values (vault references unresolved), keyed without prefix.
   *
   * @param realm the realm
   * @return the stored values, in {@link #KEYS} order
   */
  public static Map<String, String> stored(RealmModel realm) {
    Map<String, String> values = new LinkedHashMap<>();
    for (String key : KEYS) {
      String v = realm.getAttribute(attribute(key));
      if (v != null && !v.isBlank()) values.put(key, v);
    }
    return values;
  }

  /**
   * Returns the configuration a verifier should use, with vault references resolved. A reference
   * that does not resolve is left out, so the verifier reports the configuration as incomplete.
   *
   * @param session the session
   * @param realm the realm
   * @return the configuration, or empty when no vendor is configured
   */
  public static Optional<VendorConfig> resolve(KeycloakSession session, RealmModel realm) {
    String vendor = vendor(realm);
    if (vendor == null) return Optional.empty();
    Map<String, String> values = new LinkedHashMap<>();
    stored(realm)
        .forEach(
            (key, value) -> {
              if (SENSITIVE.contains(key)) {
                // Non-vault values come back unchanged from the transcriber.
                try (VaultStringSecret secret = session.vault().getStringSecret(value)) {
                  secret.get().ifPresent(v -> values.put(key, v));
                }
              } else {
                values.put(key, value);
              }
            });
    return Optional.of(new VendorConfig(vendor, values));
  }

  /**
   * Replaces the stored configuration.
   *
   * @param realm the realm
   * @param vendor the vendor id
   * @param values the values to store; keys not present are removed
   */
  public static void write(RealmModel realm, String vendor, Map<String, String> values) {
    realm.setAttribute(CONFIG_VENDOR, vendor);
    for (String key : KEYS) {
      String v = values.get(key);
      if (v == null || v.isBlank()) realm.removeAttribute(attribute(key));
      else realm.setAttribute(attribute(key), v.trim());
    }
    removeLegacy(realm);
  }

  /**
   * Removes attributes of {@link #LEGACY_KEYS}.
   *
   * @param realm the realm
   * @return true when any was present
   */
  public static boolean removeLegacy(RealmModel realm) {
    boolean removed = false;
    for (String key : LEGACY_KEYS) {
      if (realm.getAttribute(attribute(key)) != null) {
        realm.removeAttribute(attribute(key));
        removed = true;
      }
    }
    return removed;
  }

  /**
   * Removes all stored configuration.
   *
   * @param realm the realm
   */
  public static void clear(RealmModel realm) {
    realm.removeAttribute(CONFIG_VENDOR);
    KEYS.forEach(key -> realm.removeAttribute(attribute(key)));
    removeLegacy(realm);
  }

  /**
   * Returns true when a stored value is a vault reference.
   *
   * @param value the stored value
   * @return whether it looks like {@code ${vault.<key>}}
   */
  public static boolean isVaultReference(String value) {
    return value != null && value.startsWith("${vault.") && value.endsWith("}");
  }

  static String attribute(String key) {
    return CONFIG_PREFIX + "." + key;
  }
}
