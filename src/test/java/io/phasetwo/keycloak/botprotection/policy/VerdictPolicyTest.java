package io.phasetwo.keycloak.botprotection.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.phasetwo.keycloak.botprotection.verifier.VerificationResult;
import io.phasetwo.keycloak.botprotection.verifier.VerificationStatus;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class VerdictPolicyTest {

  static final Instant NOW = Instant.parse("2026-10-27T12:00:00Z");
  final VerdictPolicy policy = new VerdictPolicy(Clock.fixed(NOW, ZoneOffset.UTC));
  final PolicyConfig defaults = PolicyConfig.builder().build();

  static VerificationResult.VerificationResultBuilder valid() {
    return VerificationResult.builder().status(VerificationStatus.VALID);
  }

  static VerificationResult status(VerificationStatus s) {
    return VerificationResult.builder().status(s).build();
  }

  @Test
  void validWithoutScorePasses() {
    Verdict v = policy.decide(valid().build(), defaults);
    assertEquals(Decision.PASS, v.decision());
    assertEquals(Reason.OK, v.reason());
  }

  @Test
  void scoreAtFlagThresholdPasses() {
    assertEquals(Decision.PASS, policy.decide(valid().score(0.5).build(), defaults).decision());
  }

  @Test
  void scoreBelowFlagThresholdFlags() {
    Verdict v = policy.decide(valid().score(0.3).build(), defaults);
    assertEquals(Decision.FLAG, v.decision());
    assertEquals(Reason.LOW_SCORE, v.reason());
  }

  @Test
  void scoreBlockingIsOffByDefault() {
    assertEquals(Decision.FLAG, policy.decide(valid().score(0.0).build(), defaults).decision());
  }

  @Test
  void scoreBelowBlockThresholdBlocks() {
    PolicyConfig config = PolicyConfig.builder().blockThreshold(0.2).build();
    Verdict v = policy.decide(valid().score(0.1).build(), config);
    assertEquals(Decision.BLOCK, v.decision());
    assertEquals(Reason.LOW_SCORE, v.reason());
  }

  @Test
  void actionMismatchBlocks() {
    PolicyConfig config = PolicyConfig.builder().expectedAction("login").build();
    Verdict v = policy.decide(valid().action("register").build(), config);
    assertEquals(Decision.BLOCK, v.decision());
    assertEquals(Reason.ACTION_MISMATCH, v.reason());
  }

  @Test
  void missingActionFromVendorIsNotCompared() {
    PolicyConfig config = PolicyConfig.builder().expectedAction("login").build();
    assertEquals(Decision.PASS, policy.decide(valid().build(), config).decision());
  }

  @Test
  void missingActionFromAnActionBindingVendorBlocks() {
    PolicyConfig config = PolicyConfig.builder().expectedAction("login").build();
    Verdict v = policy.decide(valid().actionBound(true).build(), config);
    assertEquals(Decision.BLOCK, v.decision());
    assertEquals(Reason.ACTION_MISMATCH, v.reason());
    assertEquals(
        Decision.PASS,
        policy.decide(valid().actionBound(true).action("login").build(), config).decision());
  }

  @Test
  void hostnameMismatchBlocks() {
    PolicyConfig config = PolicyConfig.builder().expectedHostnames(Set.of("login.test")).build();
    Verdict v = policy.decide(valid().hostname("evil.test").build(), config);
    assertEquals(Decision.BLOCK, v.decision());
    assertEquals(Reason.HOSTNAME_MISMATCH, v.reason());
  }

  @Test
  void matchingHostnamePasses() {
    PolicyConfig config = PolicyConfig.builder().expectedHostnames(Set.of("login.test")).build();
    assertEquals(
        Decision.PASS, policy.decide(valid().hostname("login.test").build(), config).decision());
  }

  @Test
  void oldTokenBlocks() {
    Verdict v = policy.decide(valid().challengeTimestamp(NOW.minusSeconds(301)).build(), defaults);
    assertEquals(Decision.BLOCK, v.decision());
    assertEquals(Reason.TOKEN_TOO_OLD, v.reason());
  }

  @Test
  void tokenAtMaxAgePasses() {
    assertEquals(
        Decision.PASS,
        policy
            .decide(valid().challengeTimestamp(NOW.minusSeconds(300)).build(), defaults)
            .decision());
  }

  @Test
  void missingAndInvalidBlock() {
    assertEquals(
        Reason.MISSING, policy.decide(status(VerificationStatus.MISSING), defaults).reason());
    assertEquals(
        Reason.INVALID, policy.decide(status(VerificationStatus.INVALID), defaults).reason());
    assertEquals(
        Decision.BLOCK, policy.decide(status(VerificationStatus.INVALID), defaults).decision());
  }

  @ParameterizedTest
  @EnumSource(VendorErrorPolicy.class)
  void vendorErrorFollowsPolicy(VendorErrorPolicy errorPolicy) {
    PolicyConfig config = PolicyConfig.builder().vendorErrorPolicy(errorPolicy).build();
    Verdict v = policy.decide(status(VerificationStatus.ERROR), config);
    assertEquals(Decision.valueOf(errorPolicy.name()), v.decision());
    assertEquals(Reason.VENDOR_ERROR, v.reason());
  }

  @Test
  void vendorErrorFlagsByDefault() {
    assertEquals(
        Decision.FLAG, policy.decide(status(VerificationStatus.ERROR), defaults).decision());
  }

  @Test
  void misconfiguredBlocksInEnforceMode() {
    Verdict v = policy.decide(status(VerificationStatus.MISCONFIGURED), defaults);
    assertEquals(Decision.BLOCK, v.decision());
    assertEquals(Reason.NOT_CONFIGURED, v.reason());
  }

  @Test
  void misconfiguredBlocksInMonitorMode() {
    PolicyConfig monitor = PolicyConfig.builder().mode(Mode.MONITOR).build();
    Verdict v = policy.decide(status(VerificationStatus.MISCONFIGURED), monitor);
    assertEquals(Decision.BLOCK, v.decision());
    assertFalse(v.wouldBlock());
  }

  @Test
  void monitorModeDowngradesBlockToFlag() {
    PolicyConfig monitor = PolicyConfig.builder().mode(Mode.MONITOR).build();
    Verdict v = policy.decide(status(VerificationStatus.MISSING), monitor);
    assertEquals(Decision.FLAG, v.decision());
    assertEquals(Reason.MISSING, v.reason());
    assertTrue(v.wouldBlock());
  }

  @Test
  void monitorModeLeavesPassAlone() {
    PolicyConfig monitor = PolicyConfig.builder().mode(Mode.MONITOR).build();
    Verdict v = policy.decide(valid().build(), monitor);
    assertEquals(Decision.PASS, v.decision());
    assertFalse(v.wouldBlock());
  }
}
