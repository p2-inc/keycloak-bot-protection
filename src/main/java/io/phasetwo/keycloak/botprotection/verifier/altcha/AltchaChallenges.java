package io.phasetwo.keycloak.botprotection.verifier.altcha;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.keycloak.util.JsonSerialization;

/**
 * The ALTCHA proof-of-work protocol. The server picks a secret number, publishes {@code H(salt +
 * number)} with a signature, and the client finds the number by brute force.
 *
 * <p>The salt carries the challenge's parameters, terminated by {@code &} so that no digit of the
 * number can be read as part of them: {@code <24 hex>?alg=<algorithm>&expires=<epoch
 * seconds>&kid=<key id>&action=<action>&max=<maxnumber>&}. The signature is HMAC-SHA-512 over the
 * algorithm, the whole salt, the challenge and the caller's {@link AltchaBinding}, with a key
 * derived from the realm's HS512 key named by {@code kid}. Clients never compute the signature, so
 * it is HMAC-SHA-512 whatever the proof-of-work algorithm is.
 */
final class AltchaChallenges {

  static final String SHA_512 = "SHA-512";
  static final String SHA_256 = "SHA-256";
  static final Set<String> ALGORITHMS = Set.of(SHA_512, SHA_256);

  /** How far past now plus the lifetime an expiry may be, for clock differences between nodes. */
  static final Duration CLOCK_SKEW = Duration.ofSeconds(30);

  static final int MAX_ACTION_LENGTH = 64;

  /** Domain separation for the key derived from the realm's HS512 key. */
  private static final byte[] KEY_LABEL =
      "bot-protection/altcha: challenge signing key v1".getBytes(StandardCharsets.UTF_8);

  private static final String HMAC = "HmacSHA512";
  private static final SecureRandom RANDOM = new SecureRandom();
  private static final HexFormat HEX = HexFormat.of();

  private static final Pattern SALT = Pattern.compile("[0-9a-f]{24}\\?((?:[a-z]+=[^&=?]*&)+)");
  private static final Pattern EPOCH = Pattern.compile("[1-9][0-9]{0,11}");
  private static final Pattern MAX = Pattern.compile("[1-9][0-9]{0,8}");
  private static final Pattern NUMBER = Pattern.compile("0|[1-9][0-9]{0,9}");
  private static final Pattern HEX_DIGITS = Pattern.compile("[0-9a-f]+");
  private static final Set<String> PARAMS = Set.of("alg", "expires", "kid", "action", "max");

  private AltchaChallenges() {}

  /** A solution that checked out. */
  record Solved(String algorithm, String challenge, Instant expires, String action) {}

  /**
   * The result of a check: either a solution or the reason it was rejected.
   *
   * @param solved the solution, or null
   * @param error a short reason code when rejected
   */
  record Outcome(Solved solved, String error) {
    static Outcome rejected(String error) {
      return new Outcome(null, error);
    }
  }

  static AltchaChallenge create(
      AltchaKeys.Key key,
      String algorithm,
      int maxNumber,
      Instant expires,
      String action,
      AltchaBinding binding) {
    byte[] random = new byte[12];
    RANDOM.nextBytes(random);
    String salt =
        HEX.formatHex(random)
            + "?alg="
            + algorithm
            + "&expires="
            + expires.getEpochSecond()
            + "&kid="
            + encode(key.kid())
            + "&action="
            + encode(action)
            + "&max="
            + maxNumber
            + "&";
    int number = RANDOM.nextInt(maxNumber + 1);
    String challenge = hash(algorithm, salt + number);
    return new AltchaChallenge(
        algorithm, challenge, maxNumber, salt, sign(key, algorithm, salt, challenge, binding));
  }

  /**
   * Checks a submitted payload: base64 JSON with {@code algorithm}, {@code challenge}, {@code
   * number}, {@code salt} and {@code signature}. Never throws for bad input.
   *
   * @param payload the submitted token
   * @param now the current time
   * @param algorithm the only algorithm accepted
   * @param ttl the configured challenge lifetime; later expiries are rejected
   * @param keys the realm's signing keys
   * @param binding the context the challenge must have been issued for
   * @return the outcome
   */
  static Outcome check(
      String payload,
      Instant now,
      String algorithm,
      Duration ttl,
      AltchaKeys keys,
      AltchaBinding binding) {
    try {
      return checkOrThrow(payload, now, algorithm, ttl, keys, binding);
    } catch (DateTimeException | ArithmeticException | IllegalArgumentException e) {
      // IllegalArgumentException covers NumberFormatException and bad %-escapes.
      return Outcome.rejected("malformed");
    }
  }

  private static Outcome checkOrThrow(
      String payload,
      Instant now,
      String algorithm,
      Duration ttl,
      AltchaKeys keys,
      AltchaBinding binding) {
    JsonNode body;
    try {
      body = JsonSerialization.mapper.readTree(Base64.getDecoder().decode(payload.trim()));
    } catch (IOException e) {
      return Outcome.rejected("malformed");
    }
    if (body == null || !body.isObject()) return Outcome.rejected("malformed");
    String alg = text(body, "algorithm");
    String challenge = text(body, "challenge");
    String salt = text(body, "salt");
    String signature = text(body, "signature");
    JsonNode number = body.get("number");
    if (alg == null || challenge == null || salt == null || signature == null || number == null) {
      return Outcome.rejected("malformed");
    }
    if (!algorithm.equals(alg)) return Outcome.rejected("wrong-algorithm");

    Map<String, String> params = params(salt);
    if (params == null) return Outcome.rejected("malformed");
    if (!alg.equals(params.get("alg"))) return Outcome.rejected("wrong-algorithm");

    String expiresText = params.get("expires");
    if (expiresText == null || !EPOCH.matcher(expiresText).matches()) {
      return Outcome.rejected("malformed");
    }
    Instant expires = Instant.ofEpochSecond(Long.parseLong(expiresText));
    if (!now.isBefore(expires)) return Outcome.rejected("expired");
    if (expires.isAfter(now.plus(ttl).plus(CLOCK_SKEW)))
      return Outcome.rejected("expires-too-late");

    String maxText = params.get("max");
    if (maxText == null || !MAX.matcher(maxText).matches()) return Outcome.rejected("malformed");
    long max = Long.parseLong(maxText);
    // A JSON integer, digits only: no sign, fraction, exponent or leading zero.
    if (!number.isIntegralNumber() || !NUMBER.matcher(number.asText()).matches()) {
      return Outcome.rejected("bad-number");
    }
    long n = Long.parseLong(number.asText());
    if (n > max) return Outcome.rejected("bad-number");

    String action = params.get("action");
    if (action == null || action.isBlank() || action.length() > MAX_ACTION_LENGTH) {
      return Outcome.rejected("malformed");
    }
    String kid = params.get("kid");
    if (kid == null || kid.isEmpty()) return Outcome.rejected("malformed");
    AltchaKeys.Key key = keys.byKid(kid).orElse(null);
    if (key == null) return Outcome.rejected("unknown-key");

    if (challenge.length() != hexLength(alg) || !HEX_DIGITS.matcher(challenge).matches()) {
      return Outcome.rejected("malformed");
    }
    if (!equal(sign(key, alg, salt, challenge, binding), signature)) {
      return Outcome.rejected("bad-signature");
    }
    if (!equal(hash(alg, salt + n), challenge)) return Outcome.rejected("wrong-number");
    return new Outcome(new Solved(alg, challenge, expires, action), null);
  }

  /**
   * Parses the salt's parameters. Returns null unless the salt is exactly 24 hex digits, {@code ?},
   * and known {@code name=value&} pairs, each once, ending in {@code &}.
   */
  static Map<String, String> params(String salt) {
    var m = SALT.matcher(salt);
    if (!m.matches()) return null;
    Map<String, String> params = new LinkedHashMap<>();
    for (String pair : m.group(1).split("&")) {
      int eq = pair.indexOf('=');
      String name = pair.substring(0, eq);
      if (!PARAMS.contains(name)) return null;
      String value = URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
      if (params.put(name, value) != null) return null;
    }
    return params;
  }

  private static String text(JsonNode body, String field) {
    JsonNode node = body.get(field);
    return node != null && node.isTextual() ? node.asText() : null;
  }

  private static int hexLength(String algorithm) {
    return SHA_512.equals(algorithm) ? 128 : 64;
  }

  private static String encode(String value) {
    return URLEncoder.encode(value, StandardCharsets.UTF_8);
  }

  private static boolean equal(String expected, String actual) {
    return MessageDigest.isEqual(
        expected.getBytes(StandardCharsets.UTF_8), actual.getBytes(StandardCharsets.UTF_8));
  }

  static String hash(String algorithm, String value) {
    try {
      return HEX.formatHex(
          MessageDigest.getInstance(algorithm).digest(value.getBytes(StandardCharsets.UTF_8)));
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  static String sign(
      AltchaKeys.Key key, String algorithm, String salt, String challenge, AltchaBinding binding) {
    String data =
        "altcha-v1\n" + algorithm + "\n" + salt + "\n" + challenge + "\n" + binding.encoded();
    return HEX.formatHex(hmac(derive(key.secret()), data.getBytes(StandardCharsets.UTF_8)));
  }

  /** The signing key: HMAC-SHA-512 of a fixed label under the realm key. */
  private static byte[] derive(byte[] realmKey) {
    return hmac(realmKey, KEY_LABEL);
  }

  private static byte[] hmac(byte[] key, byte[] data) {
    try {
      Mac mac = Mac.getInstance(HMAC);
      mac.init(new SecretKeySpec(key, HMAC));
      return mac.doFinal(data);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }
}
