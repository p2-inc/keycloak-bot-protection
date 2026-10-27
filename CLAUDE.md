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
- `policy/VerdictPolicy`: maps a `VerificationResult` plus `PolicyConfig` to a `Verdict` (PASS / FLAG / BLOCK with a `Reason`). Pure logic, unit-tested as a truth table.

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
- Javadoc runs on source before Lombok, so never put a Lombok-generated type (e.g. a `@Builder` class) in a method signature.

## Conventions

`@AutoService`, Lombok `@JBossLog` with printf-style logging, realm config under `_providerConfig.bot-protection.*`, server config via `Config.Scope` (`KC_SPI_*`), provider ids prefixed `ext-`. HTTP through Keycloak's `HttpClientProvider` with per-request timeouts. American English. No AI attribution in commits or PRs.

## Releases

`.github/workflows/release.yml` is present but inactive (manual trigger only, job disabled): release-on-merge publishes to Maven Central, which must not happen while the repository is private. Activation steps are in the file header.
