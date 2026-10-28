package io.phasetwo.keycloak.botprotection.auth;

import static io.phasetwo.keycloak.botprotection.auth.BotRiskCondition.MATCH_FLAG;
import static io.phasetwo.keycloak.botprotection.auth.BotRiskCondition.NEGATE;
import static io.phasetwo.keycloak.botprotection.auth.BotRiskCondition.NO_VERDICT;
import static io.phasetwo.keycloak.botprotection.auth.BotRiskCondition.SCORE_BELOW;
import static io.phasetwo.keycloak.botprotection.auth.BotRiskCondition.matches;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import org.junit.jupiter.api.Test;

class BotRiskConditionTest {

  @Test
  void flagMatchesByDefault() {
    assertTrue(matches(Map.of(), "FLAG", null));
    assertFalse(matches(Map.of(), "PASS", null));
    assertFalse(matches(Map.of(), "PASS", "0.1"));
  }

  @Test
  void flagMatchingCanBeTurnedOff() {
    assertFalse(matches(Map.of(MATCH_FLAG, "false"), "FLAG", null));
  }

  @Test
  void scoreBelowThreshold() {
    Map<String, String> config = Map.of(SCORE_BELOW, "0.7");
    assertTrue(matches(config, "PASS", "0.6"));
    assertFalse(matches(config, "PASS", "0.7"));
    assertFalse(matches(config, "PASS", null));
    assertFalse(matches(Map.of(SCORE_BELOW, "lots"), "PASS", "0.1"));
  }

  @Test
  void noVerdictDoesNotMatchUnlessConfigured() {
    assertFalse(matches(Map.of(), null, null));
    assertTrue(matches(Map.of(NO_VERDICT, "match"), null, null));
  }

  @Test
  void negateInvertsVerdictsButNotTheNoVerdictAnswer() {
    assertFalse(matches(Map.of(NEGATE, "true"), "FLAG", null));
    assertTrue(matches(Map.of(NEGATE, "true"), "PASS", null));
    assertFalse(matches(Map.of(NEGATE, "true"), null, null));
    assertTrue(matches(Map.of(NEGATE, "true", NO_VERDICT, "match"), null, null));
  }
}
