package io.phasetwo.keycloak.botprotection.store;

import com.google.auto.service.AutoService;
import org.keycloak.provider.Provider;
import org.keycloak.provider.ProviderFactory;
import org.keycloak.provider.Spi;

/**
 * Short-lived counters and keys for throttles. Select an implementation with {@code
 * KC_SPI_BOT_PROTECTION_STORE_PROVIDER}; the default is {@code keycloak}.
 */
@AutoService(Spi.class)
public class BotProtectionStoreSpi implements Spi {

  public static final String NAME = "bot-protection-store";

  @Override
  public boolean isInternal() {
    return false;
  }

  @Override
  public String getName() {
    return NAME;
  }

  @Override
  public Class<? extends Provider> getProviderClass() {
    return BotProtectionStoreProvider.class;
  }

  @Override
  @SuppressWarnings("rawtypes")
  public Class<? extends ProviderFactory> getProviderFactoryClass() {
    return BotProtectionStoreProviderFactory.class;
  }
}
