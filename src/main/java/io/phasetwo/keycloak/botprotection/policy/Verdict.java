package io.phasetwo.keycloak.botprotection.policy;

import io.phasetwo.keycloak.botprotection.verifier.VerificationResult;

/**
 * The policy's answer.
 *
 * @param decision what to do
 * @param reason why; {@link Reason#OK} for a clean pass
 * @param wouldBlock true when monitor mode downgraded a BLOCK to FLAG
 * @param result the vendor result the decision was based on
 */
public record Verdict(
    Decision decision, Reason reason, boolean wouldBlock, VerificationResult result) {}
