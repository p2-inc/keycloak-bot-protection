package io.phasetwo.keycloak.botprotection.policy;

/** What a vendor outage (timeout, 5xx, unreachable) turns into. */
public enum VendorErrorPolicy {
  PASS,
  FLAG,
  BLOCK
}
