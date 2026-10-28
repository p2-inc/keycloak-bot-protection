package io.phasetwo.keycloak.botprotection.auth;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertEquals;

import jakarta.mail.BodyPart;
import jakarta.mail.Multipart;
import jakarta.mail.internet.MimeMessage;
import java.net.URI;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.keycloak.representations.idm.RealmRepresentation;

/** The email-send throttle in the reset-credentials flow, against a real SMTP server. */
@EnabledIfSystemProperty(named = "include.integration", matches = "true")
class SendThrottleTest extends FlowTestSupport {

  static final String RESET = "bp-throttle-reset";
  static final String EMAIL_SENT = "You should receive an email shortly";

  @Override
  void customizeRealm(RealmRepresentation rep) {
    rep.setResetPasswordAllowed(true);
    rep.setSmtpServer(
        Map.of(
            "host", "host.testcontainers.internal",
            "port", Integer.toString(mail.getSmtp().getPort()),
            "from", "noreply@example.test"));
  }

  @BeforeEach
  void bindResetFlow() throws Exception {
    mail.purgeEmailFromAllMailboxes();
    createFlow(
        RESET,
        "reset-credentials-choose-user",
        SendThrottleAuthenticatorFactory.PROVIDER_ID,
        "reset-credential-email",
        "reset-password");
    updateRealm(r -> r.setResetCredentialsFlow(RESET));
  }

  void configureThrottle(Map<String, String> config) {
    setExecutionConfig(RESET, SendThrottleAuthenticatorFactory.PROVIDER_ID, config);
  }

  /** Requests a reset for the username in a fresh browser; returns the page shown afterwards. */
  HttpResponse<String> requestReset(String username) throws Exception {
    BrowserLogin browser = browser();
    HttpResponse<String> chooser =
        browser.follow(browser.start(), "login-actions/reset-credentials");
    HttpResponse<String> response = browser.submit(chooser, Map.of("username", username));
    if (response.statusCode() == 302) {
      response = browser.open(URI.create(response.headers().firstValue("Location").orElseThrow()));
    }
    return response;
  }

  int emails() {
    return mail.getReceivedMessages().length;
  }

  List<Map<String, Object>> throttled() {
    return events("RESET_PASSWORD_ERROR").stream()
        .filter(e -> "send_throttled".equals(e.get("error")))
        .toList();
  }

  @Test
  void secondRequestWithinCooldownSendsNothingAndLooksTheSame() throws Exception {
    Map<String, String> labels = Map.of("realm", TEST_REALM, "limit", "user", "mode", "ENFORCE");
    double before = metric("keycloak_bot_protection_send_throttled_total", labels);
    HttpResponse<String> first = requestReset("alice");
    HttpResponse<String> second = requestReset("alice");
    assertEquals(1, emails());
    assertEquals(first.statusCode(), second.statusCode());
    assertThat(first.body(), containsString(EMAIL_SENT));
    assertThat(second.body(), containsString(EMAIL_SENT));
    assertEquals(1, throttled().size());
    assertThat(details(throttled().get(0)).get("bp_throttle"), is("user"));
    assertEquals(before + 1, metric("keycloak_bot_protection_send_throttled_total", labels));
  }

  @Test
  void unknownUsernamesAreThrottledByName() throws Exception {
    HttpResponse<String> first = requestReset("ghost");
    HttpResponse<String> second = requestReset("ghost");
    assertEquals(0, emails());
    assertThat(first.body(), containsString(EMAIL_SENT));
    assertThat(second.body(), containsString(EMAIL_SENT));
    assertEquals(1, throttled().size());
  }

  @Test
  void perIpCapAppliesAcrossUsers() throws Exception {
    configureThrottle(Map.of(SendThrottleAuthenticator.IP_LIMIT, "2"));
    createUser("bob");
    createUser("carol");
    requestReset("alice");
    requestReset("bob");
    HttpResponse<String> third = requestReset("carol");
    assertEquals(2, emails());
    assertThat(third.body(), containsString(EMAIL_SENT));
    assertThat(details(throttled().get(0)).get("bp_throttle"), is("ip"));
  }

  @Test
  void monitorModeSendsAndRecords() throws Exception {
    configureThrottle(Map.of(SendThrottleAuthenticator.MODE, "monitor"));
    requestReset("alice");
    requestReset("alice");
    assertEquals(2, emails());
    assertEquals(0, throttled().size());
  }

  @Test
  void followingTheEmailedLinkIsNotThrottled() throws Exception {
    requestReset("alice");
    assertEquals(1, emails());
    String link = resetLink((MimeMessage) mail.getReceivedMessages()[0]);
    HttpResponse<String> page = browser().open(URI.create(link));
    assertEquals(200, page.statusCode(), page.body());
    assertThat(page.body(), containsString("password-new"));
    assertEquals(0, throttled().size());
  }

  static String resetLink(MimeMessage message) throws Exception {
    String text;
    Object content = message.getContent();
    if (content instanceof Multipart multipart) {
      BodyPart part = multipart.getBodyPart(0);
      text = part.getContent().toString();
    } else {
      text = content.toString();
    }
    Matcher m = Pattern.compile("(https?://\\S+action-token\\S+)").matcher(text);
    if (!m.find()) throw new AssertionError("No action-token link in:\n" + text);
    return m.group(1).replace("&amp;", "&");
  }
}
