package io.phasetwo.keycloak.botprotection.policy;

import java.time.Duration;
import java.util.Set;
import lombok.Builder;
import lombok.Value;

/** Per-execution policy settings. Defaults match the design document. */
@Value
@Builder
public class PolicyConfig {
  @Builder.Default Mode mode = Mode.ENFORCE;

  /** Scores below this are flagged. */
  @Builder.Default double flagThreshold = 0.5;

  /** Scores below this are blocked; 0.0 disables score-based blocking. */
  @Builder.Default double blockThreshold = 0.0;

  /** Tokens solved longer ago than this are rejected. */
  @Builder.Default Duration maxTokenAge = Duration.ofSeconds(300);

  @Builder.Default VendorErrorPolicy vendorErrorPolicy = VendorErrorPolicy.FLAG;

  /** Action the token must carry; null skips the check. */
  String expectedAction;

  /** Hostnames the vendor may report; empty skips the check. */
  @Builder.Default Set<String> expectedHostnames = Set.of();
}
