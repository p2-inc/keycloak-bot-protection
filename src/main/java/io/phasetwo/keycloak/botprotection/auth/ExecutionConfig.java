package io.phasetwo.keycloak.botprotection.auth;

import io.phasetwo.keycloak.botprotection.policy.Mode;
import io.phasetwo.keycloak.botprotection.policy.PolicyConfig;
import io.phasetwo.keycloak.botprotection.policy.VendorErrorPolicy;
import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.RealmModel;
import org.keycloak.provider.ProviderConfigProperty;

/** Per-execution settings shared by every CAPTCHA step. Absent or unparseable values default. */
@JBossLog
public final class ExecutionConfig {

  public static final String MODE = "bp-mode";
  public static final String ACTION = "bp-action";
  public static final String FLAG_THRESHOLD = "bp-flag-threshold";
  public static final String BLOCK_THRESHOLD = "bp-block-threshold";
  public static final String MAX_TOKEN_AGE = "bp-max-token-age-seconds";
  public static final String VENDOR_ERROR_POLICY = "bp-vendor-error-policy";

  private final Map<String, String> values;

  public ExecutionConfig(AuthenticatorConfigModel model) {
    this.values = model != null && model.getConfig() != null ? model.getConfig() : Map.of();
  }

  /**
   * Returns the action name the token must carry.
   *
   * @param defaultAction the step's default, e.g. {@code login}
   * @return the configured action, or the default
   */
  public String action(String defaultAction) {
    String v = values.get(ACTION);
    return v == null || v.isBlank() ? defaultAction : v.trim();
  }

  /**
   * Returns the actions the realm's CAPTCHA steps expect: each step's default ({@code login},
   * {@code username}, {@code reset}, {@code magic-link}, {@code verify}, {@code register}) and every configured {@code bp-action}.
   *
   * @param realm the realm
   * @return the known actions
   */
  public static Set<String> knownActions(RealmModel realm) {
    Set<String> actions = new HashSet<>();
    actions.add(BotProtectionUsernamePasswordForm.DEFAULT_ACTION);
    actions.add(BotProtectionUsernameForm.DEFAULT_ACTION);
    actions.add(BotProtectionResetCredentialsForm.DEFAULT_ACTION);
    actions.add(BotProtectionMagicLinkForm.DEFAULT_ACTION);
    actions.add(CaptchaStepAuthenticator.DEFAULT_ACTION);
    actions.add(CaptchaRegistrationFormAction.DEFAULT_ACTION);
    realm
        .getAuthenticatorConfigsStream()
        .map(c -> c.getConfig() == null ? null : c.getConfig().get(ACTION))
        .filter(v -> v != null && !v.isBlank())
        .forEach(v -> actions.add(v.trim()));
    return actions;
  }

  /**
   * Builds the policy settings.
   *
   * @param action the expected action
   * @param hostnames hostnames the vendor may report; empty skips the check
   * @return the policy settings
   */
  public PolicyConfig policy(String action, Set<String> hostnames) {
    PolicyConfig defaults = PolicyConfig.builder().build();
    return PolicyConfig.builder()
        .mode(enumValue(MODE, Mode.class, defaults.getMode()))
        .flagThreshold(number(FLAG_THRESHOLD, defaults.getFlagThreshold()))
        .blockThreshold(number(BLOCK_THRESHOLD, defaults.getBlockThreshold()))
        .maxTokenAge(
            Duration.ofSeconds((long) number(MAX_TOKEN_AGE, defaults.getMaxTokenAge().toSeconds())))
        .vendorErrorPolicy(
            enumValue(
                VENDOR_ERROR_POLICY, VendorErrorPolicy.class, defaults.getVendorErrorPolicy()))
        .expectedAction(action)
        .expectedHostnames(hostnames)
        .build();
  }

  private double number(String key, double fallback) {
    String v = values.get(key);
    if (v == null || v.isBlank()) return fallback;
    try {
      return Double.parseDouble(v.trim());
    } catch (NumberFormatException e) {
      log.warnf("Ignoring non-numeric %s=%s; using %s", key, v, fallback);
      return fallback;
    }
  }

  private <E extends Enum<E>> E enumValue(String key, Class<E> type, E fallback) {
    String v = values.get(key);
    if (v == null || v.isBlank()) return fallback;
    try {
      return Enum.valueOf(type, v.trim().toUpperCase(Locale.ROOT));
    } catch (IllegalArgumentException e) {
      log.warnf("Ignoring unknown %s=%s; using %s", key, v, fallback);
      return fallback;
    }
  }

  /**
   * Config properties for the admin flow editor.
   *
   * @param defaultAction the step's default action name
   * @return the properties
   */
  public static List<ProviderConfigProperty> properties(String defaultAction) {
    return List.of(
        list(
            MODE,
            "Mode",
            "enforce blocks failed checks; monitor only records what would have been blocked."
                + " Missing or rejected vendor keys block in both modes.",
            "enforce",
            List.of("enforce", "monitor")),
        string(ACTION, "Action", "Action name the CAPTCHA token must carry.", defaultAction),
        string(
            FLAG_THRESHOLD,
            "Flag below score",
            "Scores (0.0 to 1.0, higher is more human) below this are flagged for later steps.",
            "0.5"),
        string(
            BLOCK_THRESHOLD,
            "Block below score",
            "Scores below this are blocked. 0.0 disables score-based blocking.",
            "0.0"),
        string(
            MAX_TOKEN_AGE,
            "Max token age (seconds)",
            "Tokens solved longer ago than this are rejected.",
            "300"),
        list(
            VENDOR_ERROR_POLICY,
            "On vendor error",
            "What a vendor timeout or outage becomes: flag (continue, mark risky), block, or pass.",
            "flag",
            List.of("flag", "block", "pass")));
  }

  private static ProviderConfigProperty string(String name, String label, String help, String def) {
    ProviderConfigProperty p = new ProviderConfigProperty();
    p.setName(name);
    p.setLabel(label);
    p.setHelpText(help);
    p.setType(ProviderConfigProperty.STRING_TYPE);
    p.setDefaultValue(def);
    return p;
  }

  private static ProviderConfigProperty list(
      String name, String label, String help, String def, List<String> options) {
    ProviderConfigProperty p = string(name, label, help, def);
    p.setType(ProviderConfigProperty.LIST_TYPE);
    p.setOptions(options);
    return p;
  }
}
