package io.phasetwo.keycloak.botprotection.verifier;

import java.util.Map;
import java.util.stream.Collectors;

/**
 * A realm's vendor configuration: the realm attributes under {@code
 * _providerConfig.bot-protection.*}, with the prefix removed.
 *
 * @param vendor the vendor id
 * @param values the remaining keys, e.g. {@code site-key}, {@code secret}
 */
public record VendorConfig(String vendor, Map<String, String> values) {

  public VendorConfig {
    values =
        values == null
            ? Map.of()
            : values.entrySet().stream()
                .filter(e -> e.getKey() != null && e.getValue() != null)
                .collect(Collectors.toUnmodifiableMap(Map.Entry::getKey, Map.Entry::getValue));
  }

  /**
   * Returns a value, or null when absent or blank.
   *
   * @param key the key without prefix
   * @return the trimmed value, or null
   */
  public String get(String key) {
    String v = values.get(key);
    return v == null || v.isBlank() ? null : v.trim();
  }
}
