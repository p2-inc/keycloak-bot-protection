package io.phasetwo.keycloak.botprotection.config;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertNull;

import io.phasetwo.keycloak.botprotection.AbstractTestBase;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

/**
 * The startup warning, checked against the two realms the container imports at startup: both have
 * a flow with a CAPTCHA step and a flow whose only CAPTCHA step is disabled, and only one has a
 * vendor configured. The configured one also carries the legacy plain-text ALTCHA key attribute,
 * which startup removes.
 */
@EnabledIfSystemProperty(named = "include.integration", matches = "true")
class MissingConfigCheckTest extends AbstractTestBase {

  @Test
  void warnsAboutRealmsWithCaptchaStepsButNoVendor() {
    String logs = container.getLogs();
    assertThat(
        logs,
        containsString(
            "Realm bp-startup-unconfigured has CAPTCHA steps in flows [bp-startup-browser] but no"
                + " bot-protection vendor configured"));
    assertThat(logs, not(containsString("Realm bp-startup-configured has CAPTCHA steps")));
  }

  @Test
  void warnsAboutMagicLinkStepsWithoutMagicLinkInstalled() {
    String warning =
        "Realm bp-startup-configured uses ext-bp-magic-link-form in flows [bp-startup-magic-link],"
            + " but the keycloak-magic-link extension (ext-magic-form) is not installed";
    if (MAGIC_LINK_INSTALLED) {
      assertThat(container.getLogs(), not(containsString(warning)));
    } else {
      assertThat(container.getLogs(), containsString(warning));
    }
  }

  @Test
  void removesTheLegacyAltchaKeyAttribute() {
    assertThat(
        container.getLogs(),
        containsString(
            "Removed the unused ALTCHA hmac-key attribute from realm bp-startup-configured"));
    assertNull(
        keycloak
            .realm("bp-startup-configured")
            .toRepresentation()
            .getAttributes()
            .get("_providerConfig.bot-protection.hmac-key"));
  }
}
