package io.phasetwo.keycloak.botprotection;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.hasItems;
import static org.hamcrest.Matchers.hasKey;

import io.phasetwo.keycloak.botprotection.auth.BotProtectionMagicLinkFormFactory;
import io.phasetwo.keycloak.botprotection.auth.BotProtectionResetCredentialsFormFactory;
import io.phasetwo.keycloak.botprotection.auth.BotProtectionUsernameFormFactory;
import io.phasetwo.keycloak.botprotection.auth.BotProtectionUsernamePasswordFormFactory;
import io.phasetwo.keycloak.botprotection.auth.BotRiskConditionFactory;
import io.phasetwo.keycloak.botprotection.auth.CaptchaRegistrationFormActionFactory;
import io.phasetwo.keycloak.botprotection.auth.CaptchaStepAuthenticatorFactory;
import io.phasetwo.keycloak.botprotection.auth.SendThrottleAuthenticatorFactory;
import io.phasetwo.keycloak.botprotection.auth.directgrant.DirectGrantGateExecutorFactory;
import io.phasetwo.keycloak.botprotection.auth.directgrant.DirectGrantRoleGateAuthenticatorFactory;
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

/** Smoke test: the server starts with the extension and registers its SPI, vendors and flow providers. */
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

  @Test
  void registersFlowProviders() {
    Map<String, SpiInfoRepresentation> spis = keycloak.serverInfo().getInfo().getProviders();
    assertThat(
        spis.get("authenticator").getProviders().keySet(),
        hasItems(
            BotProtectionUsernamePasswordFormFactory.PROVIDER_ID,
            BotProtectionUsernameFormFactory.PROVIDER_ID,
            BotProtectionResetCredentialsFormFactory.PROVIDER_ID,
            BotProtectionMagicLinkFormFactory.PROVIDER_ID,
            CaptchaStepAuthenticatorFactory.PROVIDER_ID,
            SendThrottleAuthenticatorFactory.PROVIDER_ID,
            BotRiskConditionFactory.PROVIDER_ID,
            DirectGrantRoleGateAuthenticatorFactory.PROVIDER_ID));
    assertThat(
        spis.get("form-action").getProviders(),
        hasKey(CaptchaRegistrationFormActionFactory.PROVIDER_ID));
    assertThat(
        spis.get("client-policy-executor").getProviders(),
        hasKey(DirectGrantGateExecutorFactory.PROVIDER_ID));
  }
}
