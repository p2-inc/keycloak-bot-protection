package io.phasetwo.keycloak.botprotection.verifier.altcha;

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
import java.util.Optional;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

/**
 * Public endpoint the login page fetches an ALTCHA challenge from. It answers 404 unless the realm
 * uses ALTCHA. Issuing a challenge costs one hash and one HMAC and stores nothing.
 */
public class AltchaChallengeResource {

  private static final int MAX_ACTION_LENGTH = 64;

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
    String bound =
        action == null || action.isBlank() || action.length() > MAX_ACTION_LENGTH ? null : action;
    CacheControl noStore = new CacheControl();
    noStore.setNoStore(true);
    return Response.ok(verifier.challenge(config.get(), bound)).cacheControl(noStore).build();
  }
}
