package io.phasetwo.keycloak.botprotection.auth.directgrant;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.regex.Pattern;

/**
 * An IPv4 or IPv6 address range in CIDR notation; a bare address is a single-address range. Only
 * IP literals are accepted, so parsing never triggers a DNS lookup.
 */
final class Cidr {

  private static final Pattern IPV4 = Pattern.compile("\\d{1,3}(\\.\\d{1,3}){3}");
  private static final Pattern IPV6 = Pattern.compile("[0-9a-fA-F:.]*:[0-9a-fA-F:.]*");

  private final byte[] network;
  private final int prefix;

  private Cidr(byte[] network, int prefix) {
    this.network = network;
    this.prefix = prefix;
  }

  /**
   * Parses a range such as {@code 10.0.0.0/8}, {@code 2001:db8::/32} or {@code 192.0.2.7}.
   *
   * @param value the range
   * @return the parsed range
   * @throws IllegalArgumentException if the value is not an IP literal with a valid prefix
   */
  static Cidr parse(String value) {
    if (value == null) throw new IllegalArgumentException("null range");
    String v = value.trim();
    int slash = v.indexOf('/');
    byte[] address = literal(slash < 0 ? v : v.substring(0, slash));
    if (address == null) throw new IllegalArgumentException("not an IP range: " + value);
    int bits = address.length * 8;
    int prefix = bits;
    if (slash >= 0) {
      try {
        prefix = Integer.parseInt(v.substring(slash + 1));
      } catch (NumberFormatException e) {
        throw new IllegalArgumentException("not an IP range: " + value);
      }
      if (prefix < 0 || prefix > bits) throw new IllegalArgumentException("bad prefix: " + value);
    }
    return new Cidr(mask(address, prefix), prefix);
  }

  /**
   * Returns whether the address lies in this range. Addresses that are not IP literals, or of the
   * other family, never match.
   *
   * @param ip the address
   * @return true when the address is in the range
   */
  boolean contains(String ip) {
    byte[] address = ip == null ? null : literal(ip.trim());
    if (address == null || address.length != network.length) return false;
    return java.util.Arrays.equals(mask(address, prefix), network);
  }

  private static byte[] literal(String s) {
    if (!IPV4.matcher(s).matches() && !IPV6.matcher(s).matches()) return null;
    try {
      // A literal never resolves through DNS.
      return InetAddress.getByName(s).getAddress();
    } catch (UnknownHostException e) {
      return null;
    }
  }

  private static byte[] mask(byte[] address, int prefix) {
    byte[] out = address.clone();
    for (int i = 0; i < out.length; i++) {
      int keep = Math.max(0, Math.min(8, prefix - i * 8));
      out[i] &= (byte) (0xff << (8 - keep));
    }
    return out;
  }
}
