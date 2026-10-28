package io.phasetwo.keycloak.botprotection.auth;

import static io.phasetwo.keycloak.botprotection.BotProtection.DETAIL_LATENCY;
import static io.phasetwo.keycloak.botprotection.BotProtection.DETAIL_MODE;
import static io.phasetwo.keycloak.botprotection.BotProtection.DETAIL_REASON;
import static io.phasetwo.keycloak.botprotection.BotProtection.DETAIL_SCORE;
import static io.phasetwo.keycloak.botprotection.BotProtection.DETAIL_STATUS;
import static io.phasetwo.keycloak.botprotection.BotProtection.DETAIL_VENDOR;
import static io.phasetwo.keycloak.botprotection.BotProtection.DETAIL_VERDICT;
import static io.phasetwo.keycloak.botprotection.BotProtection.DETAIL_WOULD_BLOCK;
import static io.phasetwo.keycloak.botprotection.BotProtection.NOTE_SCORE;
import static io.phasetwo.keycloak.botprotection.BotProtection.NOTE_VERDICT;

import io.phasetwo.keycloak.botprotection.config.RealmVendorConfig;
import io.phasetwo.keycloak.botprotection.metrics.BotProtectionMetrics;
import io.phasetwo.keycloak.botprotection.policy.Decision;
import io.phasetwo.keycloak.botprotection.policy.PolicyConfig;
import io.phasetwo.keycloak.botprotection.policy.Verdict;
import io.phasetwo.keycloak.botprotection.policy.VerdictPolicy;
import io.phasetwo.keycloak.botprotection.verifier.CaptchaVerifierProvider;
import io.phasetwo.keycloak.botprotection.verifier.VendorConfig;
import io.phasetwo.keycloak.botprotection.verifier.VerificationRequest;
import io.phasetwo.keycloak.botprotection.verifier.VerificationResult;
import io.phasetwo.keycloak.botprotection.verifier.VerificationStatus;
import io.phasetwo.keycloak.botprotection.verifier.WidgetSpec;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.events.EventBuilder;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.headers.SecurityHeadersProvider;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.services.Urls;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.theme.Theme;

/**
 * The CAPTCHA check shared by every protected step: renders the widget onto a form, verifies the
 * submitted token, and records the verdict.
 */
@JBossLog
public class CaptchaGate {

  static final String SCRIPT_PATH = "/js/bot-protection/captcha.js";
  public static final String MSG_FAILED = "bpCaptchaFailed";
  public static final String MSG_NOT_CONFIGURED = "bpNotConfigured";

  private final KeycloakSession session;
  private final RealmModel realm;
  private final ExecutionConfig config;
  private final String path;
  private final String action;
  private final VerdictPolicy policy = new VerdictPolicy();

  private record Vendor(CaptchaVerifierProvider verifier, VendorConfig config) {}

  /**
   * Creates the gate for the current authenticator execution.
   *
   * @param context the flow context
   * @param defaultAction the step's default action name
   */
  public CaptchaGate(AuthenticationFlowContext context, String defaultAction) {
    this(context.getSession(), context.getRealm(), context.getAuthenticatorConfig(), defaultAction);
  }

  /**
   * Creates the gate for an execution.
   *
   * @param session the session
   * @param realm the realm
   * @param executionConfig the execution's config, or null
   * @param defaultAction the step's default action name
   */
  public CaptchaGate(
      KeycloakSession session,
      RealmModel realm,
      AuthenticatorConfigModel executionConfig,
      String defaultAction) {
    this.session = session;
    this.realm = realm;
    this.config = new ExecutionConfig(executionConfig);
    this.path = defaultAction;
    this.action = config.action(defaultAction);
  }

  private Optional<Vendor> vendor() {
    Optional<VendorConfig> vendorConfig = RealmVendorConfig.resolve(session, realm);
    if (vendorConfig.isEmpty()) return Optional.empty();
    CaptchaVerifierProvider verifier =
        session.getProvider(CaptchaVerifierProvider.class, vendorConfig.get().vendor());
    if (verifier == null || !verifier.validate(vendorConfig.get()).isEmpty()) {
      return Optional.empty();
    }
    return Optional.of(new Vendor(verifier, vendorConfig.get()));
  }

  /**
   * Adds the widget to the page about to be rendered: the loader script, template attributes for
   * custom themes, and the vendor's origins in the CSP {@code frame-src}.
   *
   * @param form the form provider the page will be rendered with
   * @return false when the realm has no usable vendor configuration
   */
  public boolean prepare(LoginFormsProvider form) {
    Optional<Vendor> vendor = vendor();
    if (vendor.isEmpty()) return false;
    WidgetSpec widget = vendor.get().verifier().widget(vendor.get().config(), action);
    form.setAttribute("captchaRequired", true);
    form.setAttribute("captchaVendor", widget.getVendor());
    form.setAttribute("captchaSiteKey", widget.getSiteKey());
    form.setAttribute("captchaAction", widget.getAction());
    form.setAttribute("captchaScriptUrl", widget.getScriptUrl());
    form.setAttribute("captchaFieldName", widget.getFieldName());
    form.setAttribute("captchaParams", widget.getParams());
    String loader = loaderUrl(widget);
    if (loader != null) {
      form.addScript(loader);
      form.setAttribute("captchaLoaderScript", loader);
    }
    if (!widget.getCspOrigins().isEmpty()) {
      session
          .getProvider(SecurityHeadersProvider.class)
          .options()
          .allowFrameSrc(String.join(" ", widget.getCspOrigins()));
    }
    return true;
  }

  /**
   * Verifies the submitted token. Never calls the vendor when no token was sent.
   *
   * @param formData the submitted form
   * @param remoteIp the client address
   * @return the verdict
   */
  public Verdict verify(MultivaluedMap<String, String> formData, String remoteIp) {
    Optional<Vendor> vendor = vendor();
    PolicyConfig policyConfig = config.policy(action, expectedHostnames());
    if (vendor.isEmpty()) {
      return policy.decide(
          VerificationResult.builder().status(VerificationStatus.MISCONFIGURED).build(),
          policyConfig);
    }
    WidgetSpec widget = vendor.get().verifier().widget(vendor.get().config(), action);
    boolean sendIp = !"false".equals(vendor.get().config().get("send-remote-ip"));
    VerificationRequest request =
        VerificationRequest.builder()
            .token(formData.getFirst(widget.getFieldName()))
            .expectedAction(action)
            .expectedHostnames(policyConfig.getExpectedHostnames())
            .remoteIp(sendIp ? remoteIp : null)
            .requestId(UUID.randomUUID().toString())
            .build();
    VerificationResult result = vendor.get().verifier().verify(vendor.get().config(), request);
    return policy.decide(result, policyConfig);
  }

  /**
   * Adds the verdict to the flow's event and, unless blocked, to auth notes for later steps.
   *
   * @param context the flow context
   * @param verdict the verdict
   */
  public void record(AuthenticationFlowContext context, Verdict verdict) {
    record(context.getEvent(), context.getAuthenticationSession(), verdict);
  }

  /**
   * Adds the verdict to an event and metrics and, unless blocked, to auth notes for later steps.
   * The notes keep the riskiest result of the authentication session: a FLAG stays a FLAG and the
   * lowest score is kept, so passing a later check does not clear an earlier warning.
   *
   * @param event the event being built
   * @param authSession the authentication session
   * @param verdict the verdict
   */
  public void record(EventBuilder event, AuthenticationSessionModel authSession, Verdict verdict) {
    VerificationResult r = verdict.result();
    String vendor = RealmVendorConfig.vendor(realm);
    if (vendor != null) event.detail(DETAIL_VENDOR, vendor);
    event.detail(DETAIL_VERDICT, verdict.decision().name());
    event.detail(DETAIL_REASON, verdict.reason().name());
    event.detail(DETAIL_STATUS, r.getStatus().name());
    event.detail(DETAIL_MODE, config.policy(action, Set.of()).getMode().name());
    event.detail(DETAIL_LATENCY, Long.toString(r.getLatencyMillis()));
    if (r.getScore() != null) event.detail(DETAIL_SCORE, r.getScore().toString());
    if (verdict.wouldBlock()) event.detail(DETAIL_WOULD_BLOCK, "true");
    BotProtectionMetrics.get().verdict(realm.getName(), vendor, path, verdict);
    if (verdict.decision() != Decision.BLOCK) {
      if (!Decision.FLAG.name().equals(authSession.getAuthNote(NOTE_VERDICT))) {
        authSession.setAuthNote(NOTE_VERDICT, verdict.decision().name());
      }
      Double lowest = lower(parseScore(authSession.getAuthNote(NOTE_SCORE)), r.getScore());
      if (lowest != null) authSession.setAuthNote(NOTE_SCORE, lowest.toString());
    }
  }

  private static Double lower(Double a, Double b) {
    if (a == null) return b;
    if (b == null) return a;
    return Math.min(a, b);
  }

  /**
   * Parses a score auth note.
   *
   * @param note the note value, or null
   * @return the score, or null when absent or unparseable
   */
  public static Double parseScore(String note) {
    if (note == null || note.isBlank()) return null;
    try {
      return Double.valueOf(note.trim());
    } catch (NumberFormatException e) {
      return null;
    }
  }

  /**
   * Shows an error page for a realm without usable vendor configuration. The step fails closed:
   * nothing behind it runs, and the attempt does not count toward brute-force lockout.
   *
   * @param context the flow context
   */
  public void notConfigured(AuthenticationFlowContext context) {
    log.warnf(
        "Realm %s has a bot-protection step but no usable vendor configuration; failing closed",
        realm.getName());
    context.getEvent().detail(DETAIL_REASON, "NOT_CONFIGURED").error("captcha_not_configured");
    Response page =
        context
            .form()
            .setError(MSG_NOT_CONFIGURED)
            .createErrorPage(Response.Status.SERVICE_UNAVAILABLE);
    context.challenge(page);
  }

  private Set<String> expectedHostnames() {
    String configured = RealmVendorConfig.stored(realm).get("hostnames");
    if (configured != null) {
      return Arrays.stream(configured.split(","))
          .map(String::trim)
          .filter(s -> !s.isEmpty())
          .collect(Collectors.toUnmodifiableSet());
    }
    String host = session.getContext().getUri().getBaseUri().getHost();
    return host == null ? Set.of() : Set.of(host);
  }

  private String loaderUrl(WidgetSpec widget) {
    try {
      Theme theme = session.theme().getTheme(Theme.Type.LOGIN);
      String base =
          Urls.themeRoot(session.getContext().getUri().getBaseUri()).getPath()
              + "/login/"
              + theme.getName()
              + SCRIPT_PATH;
      StringBuilder url =
          new StringBuilder(base)
              .append("?vendor=")
              .append(encode(widget.getVendor()))
              .append("&sitekey=")
              .append(encode(widget.getSiteKey()))
              .append("&action=")
              .append(encode(widget.getAction()))
              .append("&field=")
              .append(encode(widget.getFieldName()));
      // Vendor-specific extras, e.g. ALTCHA's challenge path.
      widget
          .getParams()
          .forEach((k, v) -> url.append('&').append(encode(k)).append('=').append(encode(v)));
      return url.toString();
    } catch (IOException e) {
      log.warnf(e, "Cannot resolve the login theme; widget loader not added");
      return null;
    }
  }

  private static String encode(String value) {
    return URLEncoder.encode(value == null ? "" : value, StandardCharsets.UTF_8);
  }
}
