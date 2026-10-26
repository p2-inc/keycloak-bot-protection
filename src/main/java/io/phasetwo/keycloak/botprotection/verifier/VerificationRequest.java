package io.phasetwo.keycloak.botprotection.verifier;

import java.util.Set;
import lombok.Builder;
import lombok.Value;

/** A token to verify and what the response is expected to contain. */
@Value
@Builder
public class VerificationRequest {
  /** Token posted by the widget; null or blank when none was submitted. */
  String token;

  /** Action name the token must carry, when the vendor supports actions. */
  String expectedAction;

  /** Hostnames the vendor may report; empty means any. */
  @Builder.Default Set<String> expectedHostnames = Set.of();

  /** Client IP to forward to the vendor, or null to withhold it. */
  String remoteIp;

  /** Unique id for this verification, used as an idempotency key where supported. */
  String requestId;
}
