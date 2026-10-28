package io.phasetwo.keycloak.botprotection.verifier.altcha;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.keycloak.util.JsonSerialization;

/**
 * The ALTCHA proof-of-work protocol (SHA-256 with an HMAC-signed challenge). The server picks a
 * secret number, publishes {@code SHA-256(salt + number)} signed with the realm's HMAC key, and the
 * browser finds the number by brute force. The salt carries the expiry and the page's action as
 * {@code ?expires=<epoch seconds>&action=<action>} parameters, so they are covered by the hash and
 * the signature.
 */
final class AltchaChallenges {

  static final String ALGORITHM = "SHA-256";

  private static final SecureRandom RANDOM = new SecureRandom();
  private static final HexFormat HEX = HexFormat.of();

  private AltchaChallenges() {}

  /**
   * A challenge as the widget expects it.
   *
   * @param algorithm always {@code SHA-256}
   * @param challenge hex SHA-256 of salt and the secret number
   * @param maxnumber upper bound of the secret number
   * @param salt random hex plus the expiry and action parameters
   * @param signature hex HMAC-SHA256 of the challenge
   */
  record Challenge(
      String algorithm, String challenge, int maxnumber, String salt, String signature) {}

  /** A solution that checked out. */
  record Solved(String challenge, Instant expires, String action) {}

  static Challenge create(String hmacKey, int maxNumber, Instant expires, String action) {
    byte[] random = new byte[12];
    RANDOM.nextBytes(random);
    String salt =
        HEX.formatHex(random)
            + "?expires="
            + expires.getEpochSecond()
            + (action == null
                ? ""
                : "&action=" + URLEncoder.encode(action, StandardCharsets.UTF_8));
    int number = RANDOM.nextInt(maxNumber + 1);
    String challenge = sha256(salt + number);
    return new Challenge(ALGORITHM, challenge, maxNumber, salt, hmac(hmacKey, challenge));
  }

  /**
   * Checks a submitted payload: base64 JSON with {@code algorithm}, {@code challenge}, {@code
   * number}, {@code salt} and {@code signature}.
   *
   * @return the solved challenge, or null when the payload is malformed, forged, wrong, or expired
   */
  static Solved check(String hmacKey, String payload, Instant now) {
    JsonNode body;
    try {
      body = JsonSerialization.mapper.readTree(Base64.getDecoder().decode(payload.trim()));
    } catch (IOException | IllegalArgumentException e) {
      return null;
    }
    if (body == null || !body.isObject()) return null;
    String algorithm = body.path("algorithm").asText("");
    String challenge = body.path("challenge").asText("");
    String salt = body.path("salt").asText("");
    String signature = body.path("signature").asText("");
    JsonNode number = body.get("number");
    if (!ALGORITHM.equals(algorithm) || number == null || !number.canConvertToLong()) return null;

    Map<String, String> params = params(salt);
    Instant expires;
    try {
      expires = Instant.ofEpochSecond(Long.parseLong(params.getOrDefault("expires", "")));
    } catch (NumberFormatException e) {
      return null;
    }
    if (!now.isBefore(expires)) return null;
    if (!equal(hmac(hmacKey, challenge), signature)) return null;
    if (!equal(sha256(salt + number.asLong()), challenge)) return null;
    return new Solved(challenge, expires, params.get("action"));
  }

  private static Map<String, String> params(String salt) {
    Map<String, String> params = new LinkedHashMap<>();
    int q = salt.indexOf('?');
    if (q < 0) return params;
    for (String pair : salt.substring(q + 1).split("&")) {
      int eq = pair.indexOf('=');
      if (eq > 0) {
        params.put(
            pair.substring(0, eq),
            URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8));
      }
    }
    return params;
  }

  private static boolean equal(String expected, String actual) {
    return MessageDigest.isEqual(
        expected.getBytes(StandardCharsets.UTF_8), actual.getBytes(StandardCharsets.UTF_8));
  }

  static String sha256(String value) {
    try {
      return HEX.formatHex(
          MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  static String hmac(String key, String value) {
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(new SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
      return HEX.formatHex(mac.doFinal(value.getBytes(StandardCharsets.UTF_8)));
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  /** Returns a new random HMAC key: 32 bytes, base64url. */
  static String newKey() {
    byte[] key = new byte[32];
    RANDOM.nextBytes(key);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(key);
  }
}
