package io.phasetwo.keycloak.botprotection.verifier;

/** Normalized outcome of a vendor call. */
public enum VerificationStatus {
  /** The vendor accepted the token. */
  VALID,
  /** Bad, expired, or reused token, or a token for another site key. */
  INVALID,
  /** No token was submitted. */
  MISSING,
  /** Timeout, 5xx, unreachable, or an unparseable response. */
  ERROR,
  /** The vendor rejected our secret or key. */
  MISCONFIGURED
}
