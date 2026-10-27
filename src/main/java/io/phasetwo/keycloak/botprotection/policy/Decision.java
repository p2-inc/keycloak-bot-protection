package io.phasetwo.keycloak.botprotection.policy;

/** What the authenticator does with a verification. */
public enum Decision {
  /** Continue. */
  PASS,
  /** Continue, but record the risk so a later step (e.g. a step-up condition) can react. */
  FLAG,
  /** Stop and re-render the page with an error. */
  BLOCK
}
