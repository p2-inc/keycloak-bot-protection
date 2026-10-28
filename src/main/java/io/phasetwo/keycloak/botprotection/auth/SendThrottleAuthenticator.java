package io.phasetwo.keycloak.botprotection.auth;

import static io.phasetwo.keycloak.botprotection.BotProtection.DETAIL_MODE;
import static io.phasetwo.keycloak.botprotection.BotProtection.DETAIL_THROTTLE;
import static io.phasetwo.keycloak.botprotection.BotProtection.DETAIL_WOULD_BLOCK;

import io.phasetwo.keycloak.botprotection.metrics.BotProtectionMetrics;
import io.phasetwo.keycloak.botprotection.store.BotProtectionStoreProvider;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.authenticators.browser.AbstractUsernameFormAuthenticator;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.DefaultActionTokenKey;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.FormMessage;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.services.messages.Messages;

/**
 * Limits how often the next step may send email: a cooldown per user (or, when the user does not
 * exist, per attempted username) and a cap per client IP. A throttled request ends exactly as a
 * sent one does, with the "email sent" message, so it reveals nothing about the account; nothing is
 * sent. Place it immediately before the sending step (reset-credentials email, magic link, email
 * OTP).
 */
@JBossLog
public class SendThrottleAuthenticator implements Authenticator {

  public static final String USER_COOLDOWN = "bp-user-cooldown-seconds";
  public static final String IP_LIMIT = "bp-ip-limit";
  public static final String IP_WINDOW = "bp-ip-window-seconds";
  public static final String MODE = ExecutionConfig.MODE;

  @Override
  public void authenticate(AuthenticationFlowContext context) {
    UserModel user = context.getUser();
    // Returning through the emailed link re-runs the flow; that is not a new send.
    String tokenUser =
        context.getAuthenticationSession().getAuthNote(DefaultActionTokenKey.ACTION_TOKEN_USER_ID);
    if (user != null && tokenUser != null && Objects.equals(user.getId(), tokenUser)) {
      context.success();
      return;
    }

    Map<String, String> config = config(context.getAuthenticatorConfig());
    boolean monitor = "monitor".equalsIgnoreCase(config.get(MODE));
    String realmId = context.getRealm().getId();
    BotProtectionStoreProvider store =
        context.getSession().getProvider(BotProtectionStoreProvider.class);

    String throttled = null;
    String ip = context.getConnection().getRemoteAddr();
    if (ip != null
        && !store.tryAcquire(
            realmId + ":send-ip:" + ip,
            number(config, IP_LIMIT, 5),
            Duration.ofSeconds(number(config, IP_WINDOW, 600)))) {
      throttled = "ip";
    }
    String subject = subject(context, user);
    if (throttled == null
        && subject != null
        && !store.putIfAbsent(
            realmId + ":send-user:" + subject,
            Duration.ofSeconds(number(config, USER_COOLDOWN, 60)))) {
      throttled = "user";
    }

    if (throttled == null) {
      context.success();
      return;
    }
    context.getEvent().detail(DETAIL_THROTTLE, throttled);
    BotProtectionMetrics.get().sendThrottled(context.getRealm().getName(), throttled, monitor);
    if (monitor) {
      context.getEvent().detail(DETAIL_MODE, "MONITOR").detail(DETAIL_WOULD_BLOCK, "true");
      context.success();
      return;
    }
    log.debugf("Throttled email send in realm %s (%s)", context.getRealm().getName(), throttled);
    context.getEvent().detail(DETAIL_MODE, "ENFORCE").error("send_throttled");
    context.forkWithSuccessMessage(new FormMessage(Messages.EMAIL_SENT));
  }

  /** The user's id, or the attempted username when no such user exists. */
  private static String subject(AuthenticationFlowContext context, UserModel user) {
    if (user != null) return "u:" + user.getId();
    String attempted =
        context
            .getAuthenticationSession()
            .getAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME);
    return attempted == null || attempted.isBlank()
        ? null
        : "n:" + attempted.trim().toLowerCase(Locale.ROOT);
  }

  private static Map<String, String> config(AuthenticatorConfigModel model) {
    return model != null && model.getConfig() != null ? model.getConfig() : Map.of();
  }

  private static int number(Map<String, String> config, String key, int fallback) {
    String v = config.get(key);
    if (v == null || v.isBlank()) return fallback;
    try {
      int n = Integer.parseInt(v.trim());
      return n > 0 ? n : fallback;
    } catch (NumberFormatException e) {
      log.warnf("Ignoring non-numeric %s=%s; using %d", key, v, fallback);
      return fallback;
    }
  }

  static List<ProviderConfigProperty> properties() {
    return List.of(
        property(
            MODE,
            "Mode",
            "enforce stops throttled sends; monitor only records them.",
            ProviderConfigProperty.LIST_TYPE,
            "enforce",
            List.of("enforce", "monitor")),
        property(
            USER_COOLDOWN,
            "Per-user cooldown (seconds)",
            "Minimum time between sends for one user or attempted username.",
            ProviderConfigProperty.STRING_TYPE,
            "60",
            null),
        property(
            IP_LIMIT,
            "Sends per IP",
            "How many sends one client IP may trigger per window.",
            ProviderConfigProperty.STRING_TYPE,
            "5",
            null),
        property(
            IP_WINDOW,
            "IP window (seconds)",
            "Length of the per-IP window.",
            ProviderConfigProperty.STRING_TYPE,
            "600",
            null));
  }

  private static ProviderConfigProperty property(
      String name, String label, String help, String type, String def, List<String> options) {
    ProviderConfigProperty p = new ProviderConfigProperty();
    p.setName(name);
    p.setLabel(label);
    p.setHelpText(help);
    p.setType(type);
    p.setDefaultValue(def);
    if (options != null) p.setOptions(options);
    return p;
  }

  @Override
  public void action(AuthenticationFlowContext context) {}

  @Override
  public boolean requiresUser() {
    return false;
  }

  @Override
  public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
    return true;
  }

  @Override
  public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {}

  @Override
  public void close() {}
}
