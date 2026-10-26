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
- `verifier/`: the `captcha-verifier` SPI (`CaptchaVerifierSpi`, `CaptchaVerifierProvider`, factory) and its data classes. Vendors implement it; the verdict policy, not the verifier, decides pass/flag/block.

## Key Design Constraints

- Supports Keycloak 26.0 through current 26.x. The POM compiles against `keycloak.version` (the oldest supported, 26.0.x) so API missing on 26.0 fails the build; tests run on newer servers via `keycloak-test.version`. Do not subclass `UsernamePasswordForm`.
- Verify the CAPTCHA before any user lookup or password check. A failed CAPTCHA must not count toward brute-force lockout (`context.challenge`, never `failureChallenge`).
- Configuration errors (missing or rejected vendor keys) always fail closed, including in monitor mode. Vendor outages map to FLAG by default.
- No hard dependency on Infinispan; counters go through the store SPI.
- No dependency on keycloak-magic-link in either direction.
- This repository will be public: no customer names, hostnames, IPs, realm or client names, or incident details anywhere, including commits and PRs.

## Conventions

`@AutoService`, Lombok `@JBossLog` with printf-style logging, realm config under `_providerConfig.bot-protection.*`, server config via `Config.Scope` (`KC_SPI_*`), provider ids prefixed `ext-`. HTTP through Keycloak's `HttpClientProvider` with per-request timeouts. American English. No AI attribution in commits or PRs.

## Releases

`.github/workflows/release.yml` is present but inactive (manual trigger only, job disabled): release-on-merge publishes to Maven Central, which must not happen while the repository is private. Activation steps are in the file header.
