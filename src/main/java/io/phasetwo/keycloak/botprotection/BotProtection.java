package io.phasetwo.keycloak.botprotection;

/** Constants shared across the extension: realm config keys, provider ids, event details. */
public final class BotProtection {

  private BotProtection() {}

  /** Prefix of every realm attribute this extension reads. */
  public static final String CONFIG_PREFIX = "_providerConfig.bot-protection";

  /** Realm attribute naming the CAPTCHA vendor, e.g. {@code turnstile}. */
  public static final String CONFIG_VENDOR = CONFIG_PREFIX + ".vendor";
}
