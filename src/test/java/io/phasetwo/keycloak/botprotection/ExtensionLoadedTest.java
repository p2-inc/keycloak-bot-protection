package io.phasetwo.keycloak.botprotection;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.hasKey;

import io.phasetwo.keycloak.botprotection.verifier.CaptchaVerifierSpi;
import io.phasetwo.keycloak.botprotection.verifier.altcha.AltchaVerifier;
import io.phasetwo.keycloak.botprotection.verifier.hcaptcha.HCaptchaVerifier;
import io.phasetwo.keycloak.botprotection.verifier.recaptcha.RecaptchaEnterpriseVerifier;
import io.phasetwo.keycloak.botprotection.verifier.recaptcha.RecaptchaV3Verifier;
import io.phasetwo.keycloak.botprotection.verifier.turnstile.TurnstileVerifier;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.keycloak.representations.info.ProviderRepresentation;
import org.keycloak.representations.info.SpiInfoRepresentation;

/** Smoke test: the server starts with the extension and registers its SPI and vendors. */
@EnabledIfSystemProperty(named = "include.integration", matches = "true")
class ExtensionLoadedTest extends AbstractTestBase {

  @Test
  void registersCaptchaVerifiers() {
    Map<String, SpiInfoRepresentation> spis = keycloak.serverInfo().getInfo().getProviders();
    assertThat(spis, hasKey(CaptchaVerifierSpi.NAME));
    Map<String, ProviderRepresentation> vendors = spis.get(CaptchaVerifierSpi.NAME).getProviders();
    assertThat(vendors, hasKey(TurnstileVerifier.VENDOR));
    assertThat(vendors, hasKey(RecaptchaEnterpriseVerifier.VENDOR));
    assertThat(vendors, hasKey(RecaptchaV3Verifier.VENDOR));
    assertThat(vendors, hasKey(HCaptchaVerifier.VENDOR));
    assertThat(vendors, hasKey(AltchaVerifier.VENDOR));
  }
}
