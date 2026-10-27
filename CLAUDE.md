# CLAUDE.md

## Build & Test Commands

- `mvn clean install`: build (unit tests only)
- `mvn verify -Pcypress-tests,integration-tests`: full suite, needs Docker
- `mvn verify -Pintegration-tests -Dkeycloak-test.version=26.0.8`: run against another server version
- `mvn test -Dtest=Class#method`: one test
- `mvn spotless:apply`: format (google-java-format, enforced at compile)

Java 21. Integration tests use Testcontainers with `quay.io/phasetwo/keycloak-crdb:<version>`.

## Architecture Overview

A single jar dropped into Keycloak's `providers/`. Providers register with `@AutoService`; there is no framework. The design lives in `docs/design/design.md`; start there.

- `BotProtection`: constants (realm config keys, provider ids, event detail names).
- `verifier/`: the `captcha-verifier` SPI (`CaptchaVerifierSpi`, `CaptchaVerifierProvider`, factory) and its data classes. Vendors implement it; the verdict policy, not the verifier, decides pass/flag/block. Verifiers never throw for vendor problems; they return a `VerificationStatus`.
- `verifier/http/VendorHttp`: POST helper over Keycloak's shared HTTP client with a per-request timeout.
- `verifier/turnstile/`: Cloudflare Turnstile (provider id `turnstile`).
- `verifier/recaptcha/`: reCAPTCHA Enterprise score keys (provider id `recaptcha-enterprise`). Its request URL carries the API key; never log the URL or an exception message that could contain it.
- `config/RealmVendorConfig`: reads and writes the realm's vendor config (realm attributes `_providerConfig.bot-protection.*`) and resolves vault references for sensitive keys.
- `config/BotProtectionAdminResource`: the admin REST API below. `BotProtectionAdminResourceProviderFactory` mounts it through a dynamic proxy and `AdminAccess` calls the permission checks reflectively, because `AdminPermissionEvaluator` changed package in KC 26.3. Both are integration-tested on 26.0.8 and 26.8.1; keep it that way.
- `policy/VerdictPolicy`: maps a `VerificationResult` plus `PolicyConfig` to a `Verdict` (PASS / FLAG / BLOCK with a `Reason`). Pure logic, unit-tested as a truth table.

## Realm configuration

Realm attributes `_providerConfig.bot-protection.<key>`, managed through the REST API rather than edited directly.

| Key | Notes |
|---|---|
| `vendor` | `turnstile` or `recaptcha-enterprise` |
| `site-key` | public |
| `secret` | Turnstile; sensitive |
| `project-id` | reCAPTCHA Enterprise |
| `api-key` | reCAPTCHA Enterprise; sensitive |
| `hmac-key` | reserved for ALTCHA; sensitive |
| `hostnames` | comma-separated allowed hostnames |
| `send-remote-ip` | `true` or `false` |

Sensitive values are masked by our API, but Keycloak's own realm API returns all realm attributes to anyone who can view the realm. Store sensitive values as vault references (`${vault.<key>}`) where that matters; they are resolved only when a verifier runs.

## REST API

| Method | Path | Role | Description |
|---|---|---|---|
| GET | `/admin/realms/{realm}/bot-protection/config` | view-realm | `{vendor, config}`; sensitive values masked as `**secret**`, vault references shown as stored |
| PUT | `/admin/realms/{realm}/bot-protection/config` | manage-realm | replace; omitted keys removed; a masked value keeps the stored one; validated by the vendor's verifier; 400 with `{errors: [...]}`; admin event |
| DELETE | `/admin/realms/{realm}/bot-protection/config` | manage-realm | remove; protected flows then fail closed; admin event |

## Server configuration

| Env | Default |
|---|---|
| `KC_SPI_CAPTCHA_VERIFIER_TURNSTILE_SITEVERIFY_URL` | Cloudflare's siteverify URL (override for tests) |
| `KC_SPI_CAPTCHA_VERIFIER_TURNSTILE_TIMEOUT_MS` | 3000 |
| `KC_SPI_CAPTCHA_VERIFIER_RECAPTCHA_ENTERPRISE_BASE_URL` | `https://recaptchaenterprise.googleapis.com` (override for tests) |
| `KC_SPI_CAPTCHA_VERIFIER_RECAPTCHA_ENTERPRISE_TIMEOUT_MS` | 3000 |

## Key Design Constraints

- Supports Keycloak 26.0 through current 26.x. The POM compiles against `keycloak.version` (the oldest supported, 26.0.x) so API missing on 26.0 fails the build; tests run on newer servers via `keycloak-test.version`. Do not subclass `UsernamePasswordForm`.
- Verify the CAPTCHA before any user lookup or password check. A failed CAPTCHA must not count toward brute-force lockout (`context.challenge`, never `failureChallenge`).
- Configuration errors (missing or rejected vendor keys) always fail closed, including in monitor mode. Vendor outages map to FLAG by default.
- No hard dependency on Infinispan; counters go through the store SPI.
- No dependency on keycloak-magic-link in either direction.
- This repository will be public: no customer names, hostnames, IPs, realm or client names, or incident details anywhere, including commits and PRs.

## Test Infrastructure

- Unit tests run vendors against an in-process WireMock (`WireMockExtension`) with a plain Apache HTTP client.
- `TurnstileLiveTest` calls the real Turnstile endpoint with Cloudflare's documented test secrets; it runs only with `-Pintegration-tests` because it needs network access.
- `AbstractTestBase` starts Keycloak in a container; each integration test class must carry `@EnabledIfSystemProperty(named = "include.integration", matches = "true")`.
- `BotProtectionAdminResourceTest` creates and deletes its realm per test. Get end-user tokens from the token endpoint directly: closing an admin `Keycloak` client ends the session behind its token.
- Javadoc runs on source before Lombok, so never put a Lombok-generated type (e.g. a `@Builder` class) in a method signature.

## Conventions

`@AutoService`, Lombok `@JBossLog` with printf-style logging, realm config under `_providerConfig.bot-protection.*`, server config via `Config.Scope` (`KC_SPI_*`), provider ids prefixed `ext-`. HTTP through Keycloak's `HttpClientProvider` with per-request timeouts. American English. No AI attribution in commits or PRs.

## Releases

`.github/workflows/release.yml` is present but inactive (manual trigger only, job disabled): release-on-merge publishes to Maven Central, which must not happen while the repository is private. Activation steps are in the file header.
