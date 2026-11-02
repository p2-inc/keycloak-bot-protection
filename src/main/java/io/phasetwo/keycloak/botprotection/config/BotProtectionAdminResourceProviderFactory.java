package io.phasetwo.keycloak.botprotection.config;

import com.google.auto.service.AutoService;
import java.lang.reflect.Proxy;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.services.resources.admin.AdminEventBuilder;
import org.keycloak.services.resources.admin.ext.AdminRealmResourceProvider;
import org.keycloak.services.resources.admin.ext.AdminRealmResourceProviderFactory;

/**
 * Mounts {@link BotProtectionAdminResource} at {@code /admin/realms/{realm}/bot-protection}.
 *
 * <p>KC 26.3: {@code AdminRealmResourceProvider.getResource} changed its third parameter type (see
 * {@link AdminAccess}), so the provider is a dynamic proxy that accepts whichever signature the
 * running server declares. Revisit when support for Keycloak older than 26.3 is dropped.
 */
@AutoService(AdminRealmResourceProviderFactory.class)
public class BotProtectionAdminResourceProviderFactory
    implements AdminRealmResourceProviderFactory {

  public static final String ID = "bot-protection";

  private static final AdminRealmResourceProvider PROVIDER =
      (AdminRealmResourceProvider)
          Proxy.newProxyInstance(
              BotProtectionAdminResourceProviderFactory.class.getClassLoader(),
              new Class<?>[] {AdminRealmResourceProvider.class},
              (proxy, method, args) ->
                  switch (method.getName()) {
                    case "getResource" ->
                        new BotProtectionAdminResource(
                            (KeycloakSession) args[0],
                            (RealmModel) args[1],
                            AdminAccess.of(args[2]),
                            (AdminEventBuilder) args[3]);
                    case "close" -> null;
                    case "hashCode" -> System.identityHashCode(proxy);
                    case "equals" -> proxy == args[0];
                    case "toString" -> "BotProtectionAdminResourceProvider";
                    default -> throw new UnsupportedOperationException(method.getName());
                  });

  @Override
  public AdminRealmResourceProvider create(KeycloakSession session) {
    return PROVIDER;
  }

  @Override
  public void init(Config.Scope config) {}

  @Override
  public void postInit(KeycloakSessionFactory factory) {
    MissingConfigCheck.register(factory);
  }

  @Override
  public void close() {}

  @Override
  public String getId() {
    return ID;
  }
}
