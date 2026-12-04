package io.phasetwo.keycloak.botprotection.verifier.altcha;

/**
 * An ALTCHA challenge, in the JSON shape the ALTCHA widget and protocol expect.
 *
 * @param algorithm the proof-of-work hash, {@code SHA-512} by default or {@code SHA-256}
 * @param challenge hex hash of the salt followed by the secret number
 * @param maxnumber upper bound of the secret number
 * @param salt random hex plus the signed parameters, ending in {@code &}
 * @param signature hex HMAC-SHA-512 binding the challenge to its parameters and context
 */
public record AltchaChallenge(
    String algorithm, String challenge, int maxnumber, String salt, String signature) {}
