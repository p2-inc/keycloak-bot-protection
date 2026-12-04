package io.phasetwo.keycloak.botprotection.verifier.altcha;

import io.phasetwo.keycloak.botprotection.auth.ExecutionConfig;
import io.phasetwo.keycloak.botprotection.config.RealmVendorConfig;
import io.phasetwo.keycloak.botprotection.verifier.CaptchaVerifierProvider;
import io.phasetwo.keycloak.botprotection.verifier.VendorConfig;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.CacheControl;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.util.Map;
import java.util.Optional;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

/**
 * Public endpoint the login page fetches an ALTCHA challenge from. It answers 404 unless the realm
 * uses ALTCHA, 400 unless {@code action} is one the realm's CAPTCHA steps expect, and 429 when the
 * client address has fetched more than the realm's per-minute limit. Issuing a challenge costs one
 * hash and one HMAC; the limit costs one store slot per request.
 */
@JBossLog
public class AltchaChallengeResource {

  private final KeycloakSession session;

  public AltchaChallengeResource(KeycloakSession session) {
    this.session = session;
  }

  @GET
  @Path("altcha/challenge")
  @Produces(MediaType.APPLICATION_JSON)
  public Response challenge(@QueryParam("action") String action) {
    RealmModel realm = session.getContext().getRealm();
    Optional<VendorConfig> config = RealmVendorConfig.resolve(session, realm);
    if (config.isEmpty() || !AltchaVerifier.VENDOR.equals(config.get().vendor())) {
      throw new NotFoundException();
    }
    AltchaVerifier verifier =
        (AltchaVerifier) session.getProvider(CaptchaVerifierProvider.class, AltchaVerifier.VENDOR);
    if (!verifier.validate(config.get()).isEmpty()) throw new NotFoundException();
    if (action == null || !ExecutionConfig.knownActions(realm).contains(action)) {
      return error(Response.Status.BAD_REQUEST, "invalid_action").build();
    }
    String address = session.getContext().getConnection().getRemoteAddr();
    if (!verifier.tryIssue(config.get(), address)) {
      return error(Response.Status.TOO_MANY_REQUESTS, "rate_limited")
          .header("Retry-After", AltchaVerifier.RATE_WINDOW.toSeconds())
          .build();
    }
    AltchaChallenge challenge;
    try {
      challenge = verifier.challenge(config.get(), action);
    } catch (IllegalArgumentException e) {
      return error(Response.Status.BAD_REQUEST, "invalid_action").build();
    } catch (IllegalStateException e) {
      log.warnf(
          "Cannot issue an ALTCHA challenge in realm %s: %s", realm.getName(), e.getMessage());
      return error(Response.Status.SERVICE_UNAVAILABLE, "unavailable").build();
    }
    return Response.ok(challenge).cacheControl(noStore()).build();
  }

  private static Response.ResponseBuilder error(Response.Status status, String code) {
    return Response.status(status)
        .type(MediaType.APPLICATION_JSON)
        .entity(Map.of("error", code))
        .cacheControl(noStore());
  }

  private static CacheControl noStore() {
    CacheControl noStore = new CacheControl();
    noStore.setNoStore(true);
    return noStore;
  }
}
