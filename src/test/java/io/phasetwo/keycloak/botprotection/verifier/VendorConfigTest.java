package io.phasetwo.keycloak.botprotection.verifier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

class VendorConfigTest {

  @Test
  void blankAndMissingValuesAreNull() {
    Map<String, String> values = new HashMap<>();
    values.put("site-key", "  ");
    values.put("secret", null);
    VendorConfig config = new VendorConfig("turnstile", values);
    assertNull(config.get("site-key"));
    assertNull(config.get("secret"));
    assertNull(config.get("absent"));
  }

  @Test
  void valuesAreTrimmed() {
    VendorConfig config = new VendorConfig("turnstile", Map.of("site-key", " abc "));
    assertEquals("abc", config.get("site-key"));
  }

  @Test
  void nullMapIsEmpty() {
    assertNull(new VendorConfig("turnstile", null).get("site-key"));
  }
}
