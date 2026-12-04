package io.phasetwo.keycloak.botprotection.verifier.altcha;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

/**
 * The context an ALTCHA challenge is issued for, signed into its signature. A solution verifies
 * only against the same binding it was issued with, so a challenge fetched in one flow cannot be
 * redeemed in another.
 *
 * <p>The browser login pages use {@link #NONE}. A caller that issues challenges itself, such as a
 * native login endpoint, binds them to its transaction, e.g. {@code AltchaBinding.of("native-auth",
 * authSessionId, tabId, clientId)}. The parts are not sent to the client: only their keyed hash, as
 * part of the signature.
 */
public final class AltchaBinding {

  /** No context: the binding of the browser login pages. */
  public static final AltchaBinding NONE = new AltchaBinding(List.of());

  private final List<String> parts;

  private AltchaBinding(List<String> parts) {
    this.parts = parts;
  }

  /**
   * Returns a binding to the given parts, in order. Parts are length-prefixed when signed, so
   * {@code of("ab", "c")} and {@code of("a", "bc")} differ.
   *
   * @param parts one or more non-null values, e.g. a fixed purpose, a session id and a client id
   * @return the binding
   */
  public static AltchaBinding of(String... parts) {
    if (parts == null || parts.length == 0) {
      throw new IllegalArgumentException("a binding needs at least one part");
    }
    for (String part : parts) Objects.requireNonNull(part, "binding part");
    return new AltchaBinding(List.copyOf(Arrays.asList(parts)));
  }

  /** The unambiguous form that is signed: each part as its UTF-8 length, a colon, the part. */
  String encoded() {
    StringBuilder out = new StringBuilder();
    for (String part : parts) {
      out.append(part.getBytes(StandardCharsets.UTF_8).length).append(':').append(part);
    }
    return out.toString();
  }

  @Override
  public boolean equals(Object o) {
    return o instanceof AltchaBinding other && parts.equals(other.parts);
  }

  @Override
  public int hashCode() {
    return parts.hashCode();
  }

  @Override
  public String toString() {
    return "AltchaBinding[" + parts.size() + " parts]";
  }
}
