package io.phasetwo.keycloak.botprotection.policy;

/** Why the policy reached its decision. {@link #eventError()} is the event error string. */
public enum Reason {
  OK(null),
  LOW_SCORE("captcha_low_score"),
  ACTION_MISMATCH("captcha_mismatch"),
  HOSTNAME_MISMATCH("captcha_mismatch"),
  TOKEN_TOO_OLD("captcha_invalid"),
  INVALID("captcha_invalid"),
  MISSING("captcha_missing"),
  VENDOR_ERROR("captcha_vendor_error"),
  NOT_CONFIGURED("captcha_not_configured");

  private final String eventError;

  Reason(String eventError) {
    this.eventError = eventError;
  }

  /**
   * Returns the event error string for a blocked or flagged result.
   *
   * @return the error string, or null for {@link #OK}
   */
  public String eventError() {
    return eventError;
  }
}
