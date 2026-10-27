package io.phasetwo.keycloak.botprotection.policy;

/** Rollout mode of an execution. */
public enum Mode {
  /** Apply decisions as computed. */
  ENFORCE,
  /** Downgrade every BLOCK to FLAG, except configuration errors, and record what would happen. */
  MONITOR
}
