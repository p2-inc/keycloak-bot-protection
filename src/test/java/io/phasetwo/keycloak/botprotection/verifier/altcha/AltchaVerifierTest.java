package io.phasetwo.keycloak.botprotection.verifier.altcha;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.phasetwo.keycloak.botprotection.verifier.VendorConfig;
import io.phasetwo.keycloak.botprotection.verifier.VerificationRequest;
import io.phasetwo.keycloak.botprotection.verifier.VerificationResult;
import io.phasetwo.keycloak.botprotection.verifier.VerificationStatus;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

class AltchaVerifierTest {

  static final String KEY = "0123456789abcdef0123456789abcdef-test";
  static final VendorConfig CONFIG = new VendorConfig("altcha", Map.of("hmac-key", KEY));
  static final Instant NOW = Instant.parse("2026-10-27T12:00:00Z");

  final Set<String> used = new HashSet<>();

  AltchaVerifier verifier(Instant now) {
    return new AltchaVerifier(
        (key, ttl) -> used.add(key),
        () -> "/auth/realms/r/bot-protection/altcha/challenge",
        Duration.ofMinutes(10),
        5000,
        Clock.fixed(now, ZoneOffset.UTC));
  }

  /** Solves a challenge the way the browser does and returns the payload. */
  static String solve(AltchaChallenges.Challenge c) {
    for (int n = 0; n <= c.maxnumber(); n++) {
      if (AltchaChallenges.sha256(c.salt() + n).equals(c.challenge()))
        return payload(c, n, c.signature());
    }
    throw new AssertionError("unsolvable");
  }

  static String payload(AltchaChallenges.Challenge c, long number, String signature) {
    String json =
        String.format(
            "{\"algorithm\":\"%s\",\"challenge\":\"%s\",\"number\":%d,\"salt\":\"%s\","
                + "\"signature\":\"%s\",\"took\":12}",
            c.algorithm(), c.challenge(), number, c.salt(), signature);
    return Base64.getEncoder().encodeToString(json.getBytes(StandardCharsets.UTF_8));
  }

  VerificationResult verify(AltchaVerifier verifier, String token) {
    return verifier.verify(CONFIG, VerificationRequest.builder().token(token).build());
  }

  @Test
  void solvedChallengeIsValidOnceAndCarriesTheAction() {
    AltchaVerifier verifier = verifier(NOW);
    String token = solve(verifier.challenge(CONFIG, "login"));
    VerificationResult first = verify(verifier, token);
    assertEquals(VerificationStatus.VALID, first.getStatus());
    assertEquals("login", first.getAction());
    assertNull(first.getScore());

    VerificationResult replay = verify(verifier, token);
    assertEquals(VerificationStatus.INVALID, replay.getStatus());
    assertTrue(replay.getVendorErrorCodes().contains("already-used"));
  }

  @Test
  void wrongNumberForgedSignatureAndOtherKeyAreInvalid() {
    AltchaVerifier verifier = verifier(NOW);
    AltchaChallenges.Challenge c = verifier.challenge(CONFIG, "login");
    String good = solve(c);
    long number =
        Long.parseLong(
            new String(Base64.getDecoder().decode(good), StandardCharsets.UTF_8)
                .replaceAll(".*\"number\":(\\d+).*", "$1"));
    assertEquals(
        VerificationStatus.INVALID,
        verify(verifier, payload(c, number + 1, c.signature())).getStatus());
    assertEquals(
        VerificationStatus.INVALID,
        verify(verifier, payload(c, number, AltchaChallenges.hmac("other-key", c.challenge())))
            .getStatus());
    VendorConfig otherRealm =
        new VendorConfig("altcha", Map.of("hmac-key", "another-key-of-at-least-32-chars!!"));
    assertEquals(
        VerificationStatus.INVALID,
        verifier.verify(otherRealm, VerificationRequest.builder().token(good).build()).getStatus());
  }

  @Test
  void tamperedSaltIsInvalid() {
    AltchaVerifier verifier = verifier(NOW);
    AltchaChallenges.Challenge c = verifier.challenge(CONFIG, "register");
    String token = solve(c);
    String json = new String(Base64.getDecoder().decode(token), StandardCharsets.UTF_8);
    String forged = json.replace("action=register", "action=login");
    assertEquals(
        VerificationStatus.INVALID,
        verify(
                verifier,
                Base64.getEncoder().encodeToString(forged.getBytes(StandardCharsets.UTF_8)))
            .getStatus());
  }

  @Test
  void expiredChallengeIsInvalid() {
    String token = solve(verifier(NOW).challenge(CONFIG, "login"));
    assertEquals(
        VerificationStatus.INVALID,
        verify(verifier(NOW.plus(Duration.ofMinutes(11))), token).getStatus());
  }

  @Test
  void garbageMissingAndMisconfigured() {
    AltchaVerifier verifier = verifier(NOW);
    assertEquals(VerificationStatus.INVALID, verify(verifier, "not base64 !").getStatus());
    assertEquals(VerificationStatus.INVALID, verify(verifier, "e30=").getStatus());
    assertEquals(VerificationStatus.MISSING, verify(verifier, " ").getStatus());
    assertEquals(
        VerificationStatus.MISCONFIGURED,
        verifier
            .verify(
                new VendorConfig("altcha", Map.of()),
                VerificationRequest.builder().token("x").build())
            .getStatus());
  }

  @Test
  void completeGeneratesAKeyOnlyWhenAbsent() {
    AltchaVerifier verifier = verifier(NOW);
    VendorConfig generated = verifier.complete(new VendorConfig("altcha", Map.of()));
    assertNotNull(generated.get("hmac-key"));
    assertTrue(verifier.validate(generated).isEmpty());
    assertSame(CONFIG, verifier.complete(CONFIG));
    assertEquals(
        1, verifier.validate(new VendorConfig("altcha", Map.of("hmac-key", "short"))).size());
    assertTrue(
        verifier
            .validate(new VendorConfig("altcha", Map.of("hmac-key", "${vault.altcha}")))
            .isEmpty());
  }

  @Test
  void widgetPassesTheChallengePath() {
    assertEquals(
        "/auth/realms/r/bot-protection/altcha/challenge",
        verifier(NOW).widget(CONFIG, "login").getParams().get("challenge"));
  }
}
