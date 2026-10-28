package io.phasetwo.keycloak.botprotection.verifier.altcha;

import com.google.auto.service.AutoService;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.services.resource.RealmResourceProviderFactory;

/** Mounts {@link AltchaChallengeResource} at {@code /realms/{realm}/bot-protection}. */
@AutoService(RealmResourceProviderFactory.class)
public class AltchaChallengeResourceProviderFactory implements RealmResourceProviderFactory {

  public static final String ID = "bot-protection";

  @Override
  public RealmResourceProvider create(KeycloakSession session) {
    return new RealmResourceProvider() {
      @Override
      public Object getResource() {
        return new AltchaChallengeResource(session);
      }

      @Override
      public void close() {}
    };
  }

  @Override
  public void init(Config.Scope config) {}

  @Override
  public void postInit(KeycloakSessionFactory factory) {}

  @Override
  public void close() {}

  @Override
  public String getId() {
    return ID;
  }
}
