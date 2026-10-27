package io.phasetwo.keycloak.botprotection.config;

import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.anEmptyMap;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.hasKey;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;

import io.phasetwo.keycloak.botprotection.AbstractTestBase;
import io.restassured.http.ContentType;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.keycloak.admin.client.CreatedResponseUtil;
import org.keycloak.admin.client.resource.RealmResource;
import org.keycloak.representations.idm.AdminEventRepresentation;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.CredentialRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.RoleRepresentation;
import org.keycloak.representations.idm.UserRepresentation;

@EnabledIfSystemProperty(named = "include.integration", matches = "true")
class BotProtectionAdminResourceTest extends AbstractTestBase {

  static final String TEST_REALM = "bp-config";
  static final String PREFIX = "_providerConfig.bot-protection.";

  @BeforeEach
  void createRealm() {
    RealmRepresentation rep = new RealmRepresentation();
    rep.setRealm(TEST_REALM);
    rep.setEnabled(true);
    rep.setAdminEventsEnabled(true);
    rep.setAdminEventsDetailsEnabled(true);
    keycloak.realms().create(rep);
  }

  @AfterEach
  void deleteRealm() {
    keycloak.realm(TEST_REALM).remove();
  }

  RealmResource realm() {
    return keycloak.realm(TEST_REALM);
  }

  RequestSpecification admin() {
    return given().auth().oauth2(getAdminAccessToken());
  }

  String url() {
    return getAuthUrl() + "/admin/realms/" + TEST_REALM + "/bot-protection/config";
  }

  Response put(RequestSpecification spec, Object body) {
    return spec.contentType(ContentType.JSON).body(body).put(url());
  }

  Map<String, String> attributes() {
    return realm().toRepresentation().getAttributes();
  }

  static Map<String, Object> turnstile(Map<String, String> config) {
    return Map.of("vendor", "turnstile", "config", config);
  }

  @Test
  void emptyConfigReadsAsNoVendor() {
    Response r = admin().get(url());
    assertThat(r.statusCode(), is(200));
    assertThat(r.jsonPath().get("vendor"), nullValue());
    assertThat(r.jsonPath().getMap("config"), anEmptyMap());
  }

  @Test
  void putStoresAttributesAndGetMasksSecrets() {
    Response r = put(admin(), turnstile(Map.of("site-key", "site", "secret", "s3cret")));
    assertThat(r.statusCode(), is(204));

    Response get = admin().get(url());
    assertThat(get.jsonPath().getString("vendor"), is("turnstile"));
    assertThat(get.jsonPath().getString("config.site-key"), is("site"));
    assertThat(get.jsonPath().getString("config.secret"), is("**secret**"));

    assertThat(attributes().get(PREFIX + "vendor"), is("turnstile"));
    assertThat(attributes().get(PREFIX + "secret"), is("s3cret"));
  }

  @Test
  void maskedSecretKeepsStoredValue() {
    put(admin(), turnstile(Map.of("site-key", "site", "secret", "s3cret")));
    Response r = put(admin(), turnstile(Map.of("site-key", "site2", "secret", "**secret**")));
    assertThat(r.statusCode(), is(204));
    assertThat(attributes().get(PREFIX + "site-key"), is("site2"));
    assertThat(attributes().get(PREFIX + "secret"), is("s3cret"));
  }

  @Test
  void omittedKeysAreRemoved() {
    put(admin(), turnstile(Map.of("site-key", "site", "secret", "s3cret", "hostnames", "a.test")));
    put(admin(), turnstile(Map.of("site-key", "site", "secret", "s3cret")));
    assertThat(attributes(), not(hasKey(PREFIX + "hostnames")));
  }

  @Test
  void vaultReferenceIsShownAsStored() {
    put(admin(), turnstile(Map.of("site-key", "site", "secret", "${vault.turnstile}")));
    assertThat(admin().get(url()).jsonPath().getString("config.secret"), is("${vault.turnstile}"));
  }

  @Test
  void rejectsInvalidInput() {
    assertBadRequest(put(admin(), Map.of("config", Map.of())), "vendor is required");
    assertBadRequest(
        put(admin(), Map.of("vendor", "nope", "config", Map.of())), "Unknown vendor: nope");
    assertBadRequest(
        put(admin(), turnstile(Map.of("site-key", "s", "secret", "x", "bogus", "1"))),
        "Unknown keys: [bogus]");
    assertBadRequest(put(admin(), turnstile(Map.of("site-key", "s"))), "Turnstile requires secret");
    assertBadRequest(
        put(admin(), turnstile(Map.of("site-key", "s", "secret", "x", "send-remote-ip", "yes"))),
        "send-remote-ip must be true or false");
    assertThat(attributes(), not(hasKey(PREFIX + "vendor")));
  }

  @Test
  void maskWithoutStoredSecretIsRejected() {
    assertBadRequest(
        put(admin(), turnstile(Map.of("site-key", "s", "secret", "**secret**"))),
        "Turnstile requires secret");
  }

  @Test
  void deleteClearsConfig() {
    put(admin(), turnstile(Map.of("site-key", "site", "secret", "s3cret")));
    assertThat(admin().delete(url()).statusCode(), is(204));
    assertThat(admin().get(url()).jsonPath().get("vendor"), nullValue());
    assertThat(attributes() == null ? Map.of() : attributes(), not(hasKey(PREFIX + "secret")));
  }

  @Test
  void requiresAuthentication() {
    assertThat(given().get(url()).statusCode(), is(401));
  }

  @Test
  void viewRealmMayReadButNotWrite() {
    String token = viewerToken();
    assertThat(given().auth().oauth2(token).get(url()).statusCode(), is(200));
    assertThat(
        put(given().auth().oauth2(token), turnstile(Map.of("site-key", "s", "secret", "x")))
            .statusCode(),
        is(403));
    assertThat(given().auth().oauth2(token).delete(url()).statusCode(), is(403));
  }

  @Test
  void updateEmitsMaskedAdminEvent() {
    put(admin(), turnstile(Map.of("site-key", "site", "secret", "s3cret")));
    List<AdminEventRepresentation> events = realm().getAdminEvents();
    AdminEventRepresentation event =
        events.stream()
            .filter(
                e -> e.getResourcePath() != null && e.getResourcePath().contains("bot-protection"))
            .findFirst()
            .orElseThrow(() -> new AssertionError("no bot-protection admin event in " + events));
    assertThat(event.getOperationType(), is("UPDATE"));
    assertThat(event.getRepresentation(), containsString("**secret**"));
    assertThat(event.getRepresentation(), not(containsString("s3cret")));
  }

  void assertBadRequest(Response r, String error) {
    assertThat(r.statusCode(), is(400));
    assertThat(r.jsonPath().getList("errors", String.class), hasItem(error));
  }

  String viewerToken() {
    UserRepresentation user = new UserRepresentation();
    user.setUsername("viewer");
    user.setEmail("viewer@example.test");
    user.setFirstName("View");
    user.setLastName("Er");
    user.setEmailVerified(true);
    user.setEnabled(true);
    CredentialRepresentation password = new CredentialRepresentation();
    password.setType(CredentialRepresentation.PASSWORD);
    password.setValue("viewer-password");
    password.setTemporary(false);
    user.setCredentials(List.of(password));
    String userId = CreatedResponseUtil.getCreatedId(realm().users().create(user));

    ClientRepresentation realmManagement =
        realm().clients().findByClientId("realm-management").get(0);
    RoleRepresentation viewRealm =
        realm().clients().get(realmManagement.getId()).roles().get("view-realm").toRepresentation();
    realm()
        .users()
        .get(userId)
        .roles()
        .clientLevel(realmManagement.getId())
        .add(List.of(viewRealm));

    // Fetched directly: closing an admin Keycloak client would end the session behind the token.
    return given()
        .formParam("grant_type", "password")
        .formParam("client_id", ADMIN_CLI)
        .formParam("username", "viewer")
        .formParam("password", "viewer-password")
        .post(getAuthUrl() + "/realms/" + TEST_REALM + "/protocol/openid-connect/token")
        .jsonPath()
        .getString("access_token");
  }
}
