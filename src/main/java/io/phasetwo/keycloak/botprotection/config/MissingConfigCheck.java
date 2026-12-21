package io.phasetwo.keycloak.botprotection.config;

import io.phasetwo.keycloak.botprotection.auth.BotProtectionMagicLinkFormFactory;
import io.phasetwo.keycloak.botprotection.auth.BotProtectionResetCredentialsFormFactory;
import io.phasetwo.keycloak.botprotection.auth.BotProtectionUsernameFormFactory;
import io.phasetwo.keycloak.botprotection.auth.BotProtectionUsernamePasswordFormFactory;
import io.phasetwo.keycloak.botprotection.auth.CaptchaRegistrationFormActionFactory;
import io.phasetwo.keycloak.botprotection.auth.CaptchaStepAuthenticatorFactory;
import java.util.List;
import java.util.Set;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.models.AuthenticationFlowModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.models.utils.PostMigrationEvent;

/**
 * Removes legacy configuration attributes ({@link RealmVendorConfig#LEGACY_KEYS}) at startup, and
 * warns about realms whose flows contain a CAPTCHA step but that have no vendor
 * configured. Those steps fail closed, so without the warning the first sign is a user who cannot
 * log in.
 */
@JBossLog
public final class MissingConfigCheck {

  private MissingConfigCheck() {}

  /** Provider ids of the steps that need the realm's vendor configuration. */
  static final Set<String> CAPTCHA_STEPS =
      Set.of(
          BotProtectionUsernamePasswordFormFactory.PROVIDER_ID,
          BotProtectionUsernameFormFactory.PROVIDER_ID,
          BotProtectionResetCredentialsFormFactory.PROVIDER_ID,
          BotProtectionMagicLinkFormFactory.PROVIDER_ID,
          CaptchaStepAuthenticatorFactory.PROVIDER_ID,
          CaptchaRegistrationFormActionFactory.PROVIDER_ID);

  /**
   * Runs the check once the server has finished migrating and importing realms.
   *
   * @param factory the session factory
   */
  public static void register(KeycloakSessionFactory factory) {
    factory.register(
        event -> {
          if (event instanceof PostMigrationEvent) {
            try {
              KeycloakModelUtils.runJobInTransaction(factory, MissingConfigCheck::run);
            } catch (RuntimeException e) {
              log.warn("Could not check realms for missing bot-protection configuration", e);
            }
          }
        });
  }

  static void run(KeycloakSession session) {
    session
        .realms()
        .getRealmsStream()
        .filter(RealmVendorConfig::removeLegacy)
        .forEach(
            realm ->
                log.infof(
                    "Removed the unused ALTCHA hmac-key attribute from realm %s; ALTCHA signs"
                        + " with the realm's HS512 key",
                    realm.getName()));
    session
        .realms()
        .getRealmsStream()
        .filter(realm -> RealmVendorConfig.vendor(realm) == null)
        .forEach(
            realm -> {
              List<String> flows = flowsWithCaptchaSteps(realm);
              if (!flows.isEmpty()) {
                log.warnf(
                    "Realm %s has CAPTCHA steps in flows %s but no bot-protection vendor"
                        + " configured; those steps fail closed until one is configured",
                    realm.getName(), flows);
              }
            });
    if (!BotProtectionMagicLinkFormFactory.upstreamInstalled(session.getKeycloakSessionFactory())) {
      session
          .realms()
          .getRealmsStream()
          .forEach(
              realm -> {
                List<String> flows =
                    flowsWith(realm, Set.of(BotProtectionMagicLinkFormFactory.PROVIDER_ID));
                if (!flows.isEmpty()) {
                  log.warnf(
                      "Realm %s uses %s in flows %s, but the keycloak-magic-link extension (%s) is"
                          + " not installed; that step fails closed until it is",
                      realm.getName(),
                      BotProtectionMagicLinkFormFactory.PROVIDER_ID,
                      flows,
                      BotProtectionMagicLinkFormFactory.UPSTREAM_ID);
                }
              });
    }
  }

  /** Aliases of the flows (including sub-flows) with an enabled CAPTCHA step, sorted. */
  static List<String> flowsWithCaptchaSteps(RealmModel realm) {
    return flowsWith(realm, CAPTCHA_STEPS);
  }

  /** Aliases of the flows (including sub-flows) with an enabled step of the given ids, sorted. */
  static List<String> flowsWith(RealmModel realm, Set<String> providerIds) {
    return realm
        .getAuthenticationFlowsStream()
        .filter(
            flow ->
                realm
                    .getAuthenticationExecutionsStream(flow.getId())
                    .anyMatch(
                        e ->
                            e.getAuthenticator() != null
                                && providerIds.contains(e.getAuthenticator())
                                && !e.isDisabled()))
        .map(AuthenticationFlowModel::getAlias)
        .sorted()
        .toList();
  }
}
