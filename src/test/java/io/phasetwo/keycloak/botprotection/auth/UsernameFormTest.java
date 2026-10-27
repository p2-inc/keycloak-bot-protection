package io.phasetwo.keycloak.botprotection.auth;

import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.http.HttpResponse;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

/** Username-first browser flow: CAPTCHA on the username step, then Keycloak's password form. */
@EnabledIfSystemProperty(named = "include.integration", matches = "true")
class UsernameFormTest extends FlowTestSupport {

  static final String FLOW = "bp-username-first";

  @BeforeEach
  void bindFlow() {
    createFlow(FLOW, BotProtectionUsernameFormFactory.PROVIDER_ID, "auth-password-form");
    updateRealm(r -> r.setBrowserFlow(FLOW));
  }

  HttpResponse<String> submitUsername(String username, String token) throws Exception {
    BrowserLogin browser = browser();
    HttpResponse<String> page = browser.start();
    assertEquals(200, page.statusCode(), page.body());
    assertThat(page.body(), containsString("action=username"));
    return browser.submit(
        page,
        token == null
            ? Map.of("username", username)
            : Map.of("username", username, TOKEN_FIELD, token));
  }

  @Test
  void tokenlessUsernameIsBlockedTheSameForKnownAndUnknownUsers() throws Exception {
    HttpResponse<String> known = submitUsername("alice", null);
    HttpResponse<String> unknown = submitUsername("nobody", null);
    for (HttpResponse<String> r : new HttpResponse[] {known, unknown}) {
      assertEquals(200, r.statusCode());
      assertThat(r.body(), containsString(CAPTCHA_ERROR));
      assertThat(r.body(), not(containsString("Invalid username")));
      assertThat(r.body(), not(containsString("name=\"password\"")));
    }
    vendor.verify(0, postRequestedFor(urlEqualTo(SITEVERIFY)));
    assertThat(events("LOGIN_ERROR").get(0).get("error"), is("captcha_missing"));
  }

  @Test
  void validTokenLeadsToPasswordStepAndLogin() throws Exception {
    vendorAccepts();
    BrowserLogin browser = browser();
    HttpResponse<String> passwordPage =
        browser.submit(browser.start(), Map.of("username", "alice", TOKEN_FIELD, "tok"));
    assertEquals(200, passwordPage.statusCode());
    assertThat(passwordPage.body(), containsString("name=\"password\""));
    HttpResponse<String> done = browser.submit(passwordPage, Map.of("password", PASSWORD));
    assertTrue(BrowserLogin.redirectedToClient(done), "expected redirect, got " + done);
  }
}
