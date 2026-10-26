package io.phasetwo.keycloak.botprotection.verifier;

import org.keycloak.provider.ProviderFactory;

/** Factory for {@link CaptchaVerifierProvider}; the factory id is the vendor id. */
public interface CaptchaVerifierProviderFactory extends ProviderFactory<CaptchaVerifierProvider> {}
