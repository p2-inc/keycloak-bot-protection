package io.phasetwo.keycloak.botprotection.verifier;

import com.google.auto.service.AutoService;
import org.keycloak.provider.Provider;
import org.keycloak.provider.ProviderFactory;
import org.keycloak.provider.Spi;

/**
 * SPI for CAPTCHA vendors. Server config keys take the form {@code
 * KC_SPI_CAPTCHA_VERIFIER_<PROVIDER>_<KEY>}.
 */
@AutoService(Spi.class)
public class CaptchaVerifierSpi implements Spi {

  public static final String NAME = "captcha-verifier";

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
    return CaptchaVerifierProvider.class;
  }

  @Override
  @SuppressWarnings("rawtypes")
  public Class<? extends ProviderFactory> getProviderFactoryClass() {
    return CaptchaVerifierProviderFactory.class;
  }
}
