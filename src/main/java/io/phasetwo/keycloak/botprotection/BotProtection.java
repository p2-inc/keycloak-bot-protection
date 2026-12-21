package io.phasetwo.keycloak.botprotection;

/** Constants shared across the extension: realm config keys, auth notes, event details. */
public final class BotProtection {

  private BotProtection() {}

  /** Prefix of every realm attribute this extension reads. */
  public static final String CONFIG_PREFIX = "_providerConfig.bot-protection";

  /** Realm attribute naming the CAPTCHA vendor, e.g. {@code turnstile}. */
  public static final String CONFIG_VENDOR = CONFIG_PREFIX + ".vendor";

  /** Auth note holding the last verdict ({@code PASS} or {@code FLAG}) for later flow steps. */
  public static final String NOTE_VERDICT = "bp.verdict";

  /** Auth note holding the last normalized score, when the vendor gave one. */
  public static final String NOTE_SCORE = "bp.score";

  /**
   * Auth note: a one-time pass for Magic Link with CAPTCHA, holding the normalized username a
   * CAPTCHA was solved for ({@code *} when the passing step had no username field). Consumed by
   * the first magic-link render that reads it.
   */
  public static final String NOTE_MAGIC_LINK_PASS = "bp.magic-link.pass";

  public static final String DETAIL_VENDOR = "bp_vendor";
  public static final String DETAIL_VERDICT = "bp_verdict";
  public static final String DETAIL_REASON = "bp_reason";
  public static final String DETAIL_STATUS = "bp_status";
  public static final String DETAIL_SCORE = "bp_score";
  public static final String DETAIL_MODE = "bp_mode";
  public static final String DETAIL_WOULD_BLOCK = "bp_would_block";
  public static final String DETAIL_LATENCY = "bp_latency_ms";
  public static final String DETAIL_THROTTLE = "bp_throttle";
}
