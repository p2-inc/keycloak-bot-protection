package io.phasetwo.keycloak.botprotection;

import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.wireMockConfig;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.icegreen.greenmail.util.GreenMail;
import com.icegreen.greenmail.util.ServerSetupTest;
import dasniko.testcontainers.keycloak.KeycloakContainer;
import io.restassured.RestAssured;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.keycloak.admin.client.Keycloak;
import org.testcontainers.Testcontainers;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.utility.MountableFile;

/**
 * Base class for integration tests. Starts Keycloak in a container with this extension loaded from
 * {@code target/classes} and exposes an admin client.
 *
 * <p>Requires Docker. The server version comes from {@code -Dkeycloak-version=<tag>} (set by the
 * POM to {@code keycloak-test.version}); CI runs the suite against several 26.x versions.
 *
 * <p>Subclasses must carry {@code @EnabledIfSystemProperty(named = "include.integration", matches =
 * "true")}: JUnit conditions are not inherited from a superclass.
 */
public abstract class AbstractTestBase {

  public static final String KEYCLOAK_IMAGE =
      String.format(
          "quay.io/phasetwo/keycloak-crdb:%s", System.getProperty("keycloak-version", "26.8.3"));
  public static final String REALM = "master";
  public static final String ADMIN_CLI = "admin-cli";

  /** The server's file vault. Holds {@link #VAULT_SECRET} for the {@code bp-flow} test realm. */
  public static final String VAULT_DIR = "/opt/keycloak/vault";

  /** Value of {@code ${vault.turnstile-secret}} in the {@code bp-flow} realm. */
  public static final String VAULT_SECRET = "secret-from-the-vault";

  public static Keycloak keycloak;

  /**
   * Stands in for the CAPTCHA vendors. Runs in the test JVM and is reachable from the container at
   * {@code host.testcontainers.internal}; the verifiers are pointed at it through their {@code
   * KC_SPI_*} server options, which also proves those options are read.
   */
  public static final WireMockServer vendor = startVendor();

  /** SMTP server for flows that send email; reachable from the container like {@link #vendor}. */
  public static final GreenMail mail = startMail();

  private static final Path MAGIC_LINK_JAR =
      Path.of("target/test-providers/keycloak-magic-link.jar");

  /**
   * Whether keycloak-magic-link is in the server's providers, for the Magic Link with CAPTCHA tests.
   * The integration-tests profile stages the jar; {@code -Dinclude.magic-link=false}, or a server
   * older than 26.4 (the release does not start on 26.0), leaves it out, and the not-installed path
   * is tested instead.
   */
  public static final boolean MAGIC_LINK_INSTALLED =
      Files.exists(MAGIC_LINK_JAR)
          && !"false".equals(System.getProperty("include.magic-link"))
          && magicLinkSupports(System.getProperty("keycloak-version", "26.8.3"));

  /** The keycloak-magic-link release the tests use does not start on Keycloak 26.0. */
  private static boolean magicLinkSupports(String keycloakVersion) {
    String[] parts = keycloakVersion.split("\\.");
    try {
      int major = Integer.parseInt(parts[0]);
      int minor = parts.length > 1 ? Integer.parseInt(parts[1]) : 0;
      return major > 26 || (major == 26 && minor >= 4);
    } catch (NumberFormatException e) {
      return true;
    }
  }

  public static final KeycloakContainer container = buildContainer();

  private static GreenMail startMail() {
    GreenMail server = new GreenMail(ServerSetupTest.SMTP.dynamicPort());
    server.start();
    Testcontainers.exposeHostPorts(server.getSmtp().getPort());
    return server;
  }

  private static WireMockServer startVendor() {
    WireMockServer server = new WireMockServer(wireMockConfig().dynamicPort());
    server.start();
    Testcontainers.exposeHostPorts(server.port());
    return server;
  }

  private static KeycloakContainer buildContainer() {
    KeycloakContainer keycloakContainer =
        new KeycloakContainer(KEYCLOAK_IMAGE)
            .withContextPath("/auth")
            .withReuse(true)
            .withAccessToHost(true)
            .withEnv(
                "KC_SPI_CAPTCHA_VERIFIER_TURNSTILE_SITEVERIFY_URL",
                vendorUrl("/turnstile/siteverify"))
            .withEnv(
                "KC_SPI_CAPTCHA_VERIFIER_RECAPTCHA_ENTERPRISE_BASE_URL", vendorUrl("/recaptcha"))
            .withEnv(
                "KC_SPI_CAPTCHA_VERIFIER_RECAPTCHA_V3_SITEVERIFY_URL",
                vendorUrl("/recaptcha-v3/siteverify"))
            .withEnv(
                "KC_SPI_CAPTCHA_VERIFIER_HCAPTCHA_SITEVERIFY_URL",
                vendorUrl("/hcaptcha/siteverify"))
            .withEnv("KC_VAULT", "file")
            .withEnv("KC_VAULT_DIR", VAULT_DIR)
            .withCopyToContainer(
                Transferable.of(VAULT_SECRET), VAULT_DIR + "/bp-flow_turnstile-secret")
            .withRealmImportFiles(
                "/realms/bp-startup-unconfigured.json", "/realms/bp-startup-configured.json")
            .withEnabledMetrics()
            .withProviderClassesFrom("target/classes");
    if (MAGIC_LINK_INSTALLED) {
      keycloakContainer = keycloakContainer.withProviderLibsFrom(List.of(MAGIC_LINK_JAR.toFile()));
    }
    // The extension runs inside the server, so coverage is collected there. Skipped when the agent
    // has not been staged (plain `mvn test` or an IDE run).
    if (isJacocoPresent()) {
      keycloakContainer =
          keycloakContainer
              .withCopyFileToContainer(
                  MountableFile.forHostPath(Path.of("target/jacoco-agent/"), 0755), "/jacoco-agent")
              .withEnv(
                  "JAVA_OPTS_APPEND",
                  "-javaagent:/jacoco-agent/org.jacoco.agent-runtime.jar=destfile=/tmp/jacoco.exec");
    }
    return keycloakContainer;
  }

  /** URL of the vendor stand-in as seen from inside the container. */
  public static String vendorUrl(String path) {
    return "http://host.testcontainers.internal:" + vendor.port() + path;
  }

  private static boolean isJacocoPresent() {
    return Files.exists(Path.of("target/jacoco-agent/org.jacoco.agent-runtime.jar"));
  }

  @BeforeAll
  public static void beforeAll() {
    container.start();
    keycloak =
        Keycloak.getInstance(
            getAuthUrl(),
            REALM,
            container.getAdminUsername(),
            container.getAdminPassword(),
            ADMIN_CLI);
  }

  /**
   * Stops the container, then copies its coverage data out. The agent writes {@code destfile} only
   * when the JVM exits, so the stop must come first.
   */
  @AfterAll
  public static void tearDown() throws IOException {
    if (isJacocoPresent()) {
      String containerId = container.getContainerId();
      String shortId = containerId.length() > 12 ? containerId.substring(0, 12) : containerId;
      container.getDockerClient().stopContainerCmd(containerId).exec();
      Files.createDirectories(Path.of("target", "jacoco-report"));
      container.copyFileFromContainer(
          "/tmp/jacoco.exec", "./target/jacoco-report/jacoco-%s.exec".formatted(shortId));
    }
    container.stop();
  }

  /** Base auth server URL, e.g. {@code http://localhost:32768/auth}. */
  public static String getAuthUrl() {
    return container.getAuthServerUrl();
  }

  /**
   * Sums the samples of a metric whose labels include the given ones, as scraped from the
   * management interface. Meters outlive the per-test realms, so compare before and after.
   *
   * @param name the Prometheus name, e.g. {@code keycloak_bot_protection_verdicts_total}
   * @param labels labels every counted sample must carry
   * @return the sum, 0 when no sample matches
   */
  public static double metric(String name, Map<String, String> labels) {
    String body =
        RestAssured.given()
            .get(container.getMgmtServerUrl() + "/metrics")
            .then()
            .statusCode(200)
            .extract()
            .asString();
    double sum = 0;
    for (String line : body.split("\n")) {
      if (!line.startsWith(name + "{")) continue;
      int close = line.lastIndexOf('}');
      String labelText = line.substring(name.length() + 1, close);
      boolean matches =
          labels.entrySet().stream()
              .allMatch(e -> labelText.contains(e.getKey() + "=\"" + e.getValue() + "\""));
      if (matches) sum += Double.parseDouble(line.substring(close + 1).trim());
    }
    return sum;
  }

  /** Current admin bearer token, for rest-assured {@code given().auth().oauth2(...)}. */
  public static String getAdminAccessToken() {
    return keycloak.tokenManager().getAccessTokenString();
  }
}
