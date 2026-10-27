package io.phasetwo.keycloak.botprotection.store.memory;

import com.google.auto.service.AutoService;
import io.phasetwo.keycloak.botprotection.store.BotProtectionStoreProvider;
import io.phasetwo.keycloak.botprotection.store.BotProtectionStoreProviderFactory;
import java.time.Clock;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

/**
 * Node-local store, opt-in with {@code KC_SPI_BOT_PROTECTION_STORE_PROVIDER=memory}. Size with
 * {@code KC_SPI_BOT_PROTECTION_STORE_MEMORY_MAX_ENTRIES} (default 100000).
 */
@AutoService(BotProtectionStoreProviderFactory.class)
public class MemoryStoreFactory implements BotProtectionStoreProviderFactory {

  public static final String PROVIDER_ID = "memory";

  private MemoryStore store;

  @Override
  public BotProtectionStoreProvider create(KeycloakSession session) {
    return store;
  }

  @Override
  public void init(Config.Scope config) {
    store = new MemoryStore(config.getInt("maxEntries", 100_000), Clock.systemUTC());
  }

  @Override
  public void postInit(KeycloakSessionFactory factory) {}

  @Override
  public void close() {}

  @Override
  public String getId() {
    return PROVIDER_ID;
  }
}
