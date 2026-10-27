package io.phasetwo.keycloak.botprotection.store.keycloak;

import com.google.auto.service.AutoService;
import io.phasetwo.keycloak.botprotection.store.BotProtectionStoreProvider;
import io.phasetwo.keycloak.botprotection.store.BotProtectionStoreProviderFactory;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.SingleUseObjectProvider;

/** The default store: Keycloak's {@link SingleUseObjectProvider}. */
@AutoService(BotProtectionStoreProviderFactory.class)
public class SingleUseObjectStoreFactory implements BotProtectionStoreProviderFactory {

  public static final String PROVIDER_ID = "keycloak";

  @Override
  public BotProtectionStoreProvider create(KeycloakSession session) {
    return new SingleUseObjectStore(session.singleUseObjects());
  }

  @Override
  public int order() {
    return 100;
  }

  @Override
  public void init(Config.Scope config) {}

  @Override
  public void postInit(KeycloakSessionFactory factory) {}

  @Override
  public void close() {}

  @Override
  public String getId() {
    return PROVIDER_ID;
  }
}
