package io.phasetwo.keycloak.botprotection.auth.directgrant;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class CidrTest {

  @Test
  void ipv4Ranges() {
    Cidr range = Cidr.parse("10.1.0.0/16");
    assertTrue(range.contains("10.1.0.1"));
    assertTrue(range.contains("10.1.255.255"));
    assertFalse(range.contains("10.2.0.1"));
    assertTrue(Cidr.parse("0.0.0.0/0").contains("203.0.113.9"));
    assertTrue(Cidr.parse("192.0.2.0/25").contains("192.0.2.127"));
    assertFalse(Cidr.parse("192.0.2.0/25").contains("192.0.2.128"));
  }

  @Test
  void hostBitsInTheNetworkAreIgnored() {
    assertTrue(Cidr.parse("10.1.2.3/8").contains("10.200.0.1"));
  }

  @Test
  void bareAddressIsASingleHost() {
    Cidr host = Cidr.parse("192.0.2.7");
    assertTrue(host.contains("192.0.2.7"));
    assertFalse(host.contains("192.0.2.8"));
  }

  @Test
  void ipv6Ranges() {
    Cidr range = Cidr.parse("2001:db8::/32");
    assertTrue(range.contains("2001:db8:1::1"));
    assertFalse(range.contains("2001:db9::1"));
    assertTrue(Cidr.parse("::/0").contains("::1"));
  }

  @Test
  void familiesDoNotMix() {
    assertFalse(Cidr.parse("0.0.0.0/0").contains("2001:db8::1"));
    assertFalse(Cidr.parse("::/0").contains("192.0.2.1"));
  }

  @ParameterizedTest
  @ValueSource(
      strings = {"", "localhost", "example.com", "10.0.0.0/33", "::/129", "10.0.0.0/x", "1.2.3"})
  void rejectsNonLiterals(String value) {
    assertThrows(IllegalArgumentException.class, () -> Cidr.parse(value));
  }

  @ParameterizedTest
  @ValueSource(strings = {"localhost", "example.com", "", "not-an-ip"})
  void nonLiteralAddressesNeverMatch(String ip) {
    assertFalse(Cidr.parse("0.0.0.0/0").contains(ip));
    assertFalse(Cidr.parse("::/0").contains(ip));
  }
}
