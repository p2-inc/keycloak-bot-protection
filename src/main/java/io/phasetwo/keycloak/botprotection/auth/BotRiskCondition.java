package io.phasetwo.keycloak.botprotection.auth;

import static io.phasetwo.keycloak.botprotection.BotProtection.NOTE_SCORE;
import static io.phasetwo.keycloak.botprotection.BotProtection.NOTE_VERDICT;

import io.phasetwo.keycloak.botprotection.policy.Decision;
import java.util.List;
import java.util.Map;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticator;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.provider.ProviderConfigProperty;

/**
 * Matches when an earlier CAPTCHA step in this authentication flagged the attempt, or scored it
 * below a threshold. Wrap an OTP or email-OTP sub-flow with it so a risky login steps up instead of
 * being blocked.
 *
 * <p>Reads the {@code bp.verdict} and {@code bp.score} auth notes the CAPTCHA steps write. When no
 * CAPTCHA ran (a passkey login, a flow without one) the configured no-verdict answer applies as is;
 * negate does not invert it.
 */
@JBossLog
public class BotRiskCondition implements ConditionalAuthenticator {

  public static final String MATCH_FLAG = "bp-match-flag";
  public static final String SCORE_BELOW = "bp-score-below";
  public static final String NO_VERDICT = "bp-no-verdict";
  public static final String NEGATE = "bp-negate";

  static final BotRiskCondition SINGLETON = new BotRiskCondition();

  @Override
  public boolean matchCondition(AuthenticationFlowContext context) {
    return matches(
        config(context.getAuthenticatorConfig()),
        context.getAuthenticationSession().getAuthNote(NOTE_VERDICT),
        context.getAuthenticationSession().getAuthNote(NOTE_SCORE));
  }

  static boolean matches(Map<String, String> config, String verdictNote, String scoreNote) {
    if (verdictNote == null) return "match".equalsIgnoreCase(config.get(NO_VERDICT));
    boolean risky =
        (!"false".equalsIgnoreCase(config.get(MATCH_FLAG))
                && Decision.FLAG.name().equals(verdictNote))
            || below(CaptchaGate.parseScore(scoreNote), config.get(SCORE_BELOW));
    return risky != Boolean.parseBoolean(config.get(NEGATE));
  }

  private static boolean below(Double score, String threshold) {
    if (score == null || threshold == null || threshold.isBlank()) return false;
    try {
      return score < Double.parseDouble(threshold.trim());
    } catch (NumberFormatException e) {
      log.warnf("Ignoring non-numeric %s=%s", SCORE_BELOW, threshold);
      return false;
    }
  }

  private static Map<String, String> config(AuthenticatorConfigModel model) {
    return model != null && model.getConfig() != null ? model.getConfig() : Map.of();
  }

  @Override
  public void action(AuthenticationFlowContext context) {}

  @Override
  public boolean requiresUser() {
    return false;
  }

  @Override
  public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {}

  @Override
  public void close() {}

  static List<ProviderConfigProperty> properties() {
    ProviderConfigProperty flag = new ProviderConfigProperty();
    flag.setName(MATCH_FLAG);
    flag.setLabel("Match flagged");
    flag.setHelpText(
        "Match when a CAPTCHA step flagged the attempt: a score below its flag threshold, a vendor"
            + " error under the flag policy, or a check monitor mode would have blocked.");
    flag.setType(ProviderConfigProperty.BOOLEAN_TYPE);
    flag.setDefaultValue("true");

    ProviderConfigProperty score = new ProviderConfigProperty();
    score.setName(SCORE_BELOW);
    score.setLabel("Match scores below");
    score.setHelpText(
        "Also match when the lowest score (0.0 to 1.0, higher is more human) is below this. Empty"
            + " disables it. Vendors without scores (Turnstile, ALTCHA) never match it.");
    score.setType(ProviderConfigProperty.STRING_TYPE);

    ProviderConfigProperty none = new ProviderConfigProperty();
    none.setName(NO_VERDICT);
    none.setLabel("When no CAPTCHA ran");
    none.setHelpText(
        "The answer when no CAPTCHA step ran in this authentication, e.g. a passkey login. Not"
            + " affected by negate.");
    none.setType(ProviderConfigProperty.LIST_TYPE);
    none.setOptions(List.of("no-match", "match"));
    none.setDefaultValue("no-match");

    ProviderConfigProperty negate = new ProviderConfigProperty();
    negate.setName(NEGATE);
    negate.setLabel("Negate");
    negate.setHelpText("Invert the result, so the sub-flow runs only for attempts that look fine.");
    negate.setType(ProviderConfigProperty.BOOLEAN_TYPE);
    negate.setDefaultValue("false");

    return List.of(flag, score, none, negate);
  }
}
