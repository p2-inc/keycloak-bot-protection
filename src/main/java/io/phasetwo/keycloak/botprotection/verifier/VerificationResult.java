package io.phasetwo.keycloak.botprotection.verifier;

import java.time.Instant;
import java.util.List;
import lombok.Builder;
import lombok.Value;

/** Normalized vendor response. */
@Value
@Builder
public class VerificationResult {
  VerificationStatus status;

  /** 0.0 to 1.0, higher is more likely human; null when the vendor gives no score. */
  Double score;

  String action;

  /**
   * True when the vendor binds an action into every token, so a result without one is a mismatch
   * rather than a vendor that does not report actions.
   */
  boolean actionBound;

  String hostname;

  Instant challengeTimestamp;

  @Builder.Default List<String> vendorErrorCodes = List.of();

  long latencyMillis;
}
