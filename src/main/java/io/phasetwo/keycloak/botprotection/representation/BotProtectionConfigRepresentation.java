package io.phasetwo.keycloak.botprotection.representation;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.LinkedHashMap;
import java.util.Map;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/** Realm vendor configuration as exchanged with the admin REST API. */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class BotProtectionConfigRepresentation {
  /** Vendor id, e.g. {@code turnstile}; null when unconfigured. */
  @JsonProperty("vendor")
  private String vendor;

  /** Vendor settings keyed without prefix; sensitive values are masked on read. */
  @JsonProperty("config")
  @Builder.Default
  private Map<String, String> config = new LinkedHashMap<>();
}
