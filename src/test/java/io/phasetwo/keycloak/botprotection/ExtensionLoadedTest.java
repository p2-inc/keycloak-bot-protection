package io.phasetwo.keycloak.botprotection;

import static org.junit.jupiter.api.Assertions.assertNotNull;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

/**
 * Smoke test: the server starts with the extension jar and the admin API answers. Keycloak lists an
 * SPI in server info only once it has a provider, so SPI registration is asserted by the first
 * vendor's tests rather than here.
 */
@EnabledIfSystemProperty(named = "include.integration", matches = "true")
class ExtensionLoadedTest extends AbstractTestBase {

  @Test
  void serverStartsWithExtension() {
    assertNotNull(keycloak.serverInfo().getInfo().getSystemInfo().getVersion());
  }
}
