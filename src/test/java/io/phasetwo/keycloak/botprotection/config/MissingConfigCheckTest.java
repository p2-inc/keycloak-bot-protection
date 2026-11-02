package io.phasetwo.keycloak.botprotection.config;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;

import io.phasetwo.keycloak.botprotection.AbstractTestBase;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

/**
 * The startup warning, checked against the two realms the container imports at startup: both have
 * a flow with a CAPTCHA step and a flow whose only CAPTCHA step is disabled, and only one has a
 * vendor configured.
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
}
