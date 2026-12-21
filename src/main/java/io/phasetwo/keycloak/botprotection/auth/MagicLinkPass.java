package io.phasetwo.keycloak.botprotection.auth;

import static io.phasetwo.keycloak.botprotection.BotProtection.NOTE_MAGIC_LINK_PASS;

import java.util.Locale;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * The one-time pass that lets Magic Link with CAPTCHA send on render after an earlier CAPTCHA step.
 * A passing check records the username it was solved for; the magic-link step consumes the pass on
 * its next render and sends only when the pass matches the user the email would go to. One solve
 * therefore allows one send, for one subject.
 */
final class MagicLinkPass {

  /** Recorded by steps without a username field (the CAPTCHA step): any one subject, once. */
  static final String ANY = "*";

  private MagicLinkPass() {}

  /**
   * Records a pass after a passing (or flagged) CAPTCHA check.
   *
   * @param authSession the authentication session
   * @param username the submitted username, or null when the step has no username field
   */
  static void record(AuthenticationSessionModel authSession, String username) {
    String subject = username == null ? ANY : normalize(username);
    if (subject == null) subject = ANY;
    authSession.setAuthNote(NOTE_MAGIC_LINK_PASS, subject);
  }

  /**
   * Removes and returns the pass.
   *
   * @param authSession the authentication session
   * @return the recorded subject, or null when there was none
   */
  static String consume(AuthenticationSessionModel authSession) {
    String pass = authSession.getAuthNote(NOTE_MAGIC_LINK_PASS);
    authSession.removeAuthNote(NOTE_MAGIC_LINK_PASS);
    return pass;
  }

  /** Drops any outstanding pass. */
  static void clear(AuthenticationSessionModel authSession) {
    authSession.removeAuthNote(NOTE_MAGIC_LINK_PASS);
  }

  /**
   * Whether a pass covers the email the magic-link form would send. The form sends to the flow's
   * user when there is one, otherwise to the attempted username; the pass must name that subject.
   *
   * @param pass the consumed pass, or null
   * @param user the flow's user, or null
   * @param attemptedUsername the attempted username auth note, or null
   * @return true when the send may go ahead
   */
  static boolean covers(String pass, UserModel user, String attemptedUsername) {
    if (pass == null) return false;
    if (ANY.equals(pass)) return true;
    if (user != null) {
      return pass.equals(normalize(user.getUsername())) || pass.equals(normalize(user.getEmail()));
    }
    return pass.equals(normalize(attemptedUsername));
  }

  static String normalize(String value) {
    if (value == null) return null;
    String v = value.trim().toLowerCase(Locale.ROOT);
    return v.isEmpty() ? null : v;
  }
}
