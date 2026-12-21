# CLAUDE.md

## Build & Test Commands

- `mvn clean install`: build (unit tests only)
- `mvn verify -Pcypress-tests,integration-tests`: full suite, needs Docker
- `mvn verify -Pintegration-tests -Dkeycloak-test.version=26.0.8`: run against another server version
- `mvn test -Dtest=Class#method`: one test
- `mvn spotless:apply`: format (google-java-format, enforced at compile)

Java 21. Integration tests use Testcontainers with `quay.io/phasetwo/keycloak-crdb:<version>`.

## Architecture Overview

A single jar dropped into Keycloak's `providers/`. Providers register with `@AutoService`; there is no framework. The design lives in `docs/design/design.md`; start there. User documentation is `README.md` (settings, REST API, events, metrics, server options) and `docs/migrating-from-magic-link-turnstile.md`; update them with any change to a provider id, setting, default, event detail or metric.

- `BotProtection`: constants (realm config keys, provider ids, event detail names).
- `verifier/`: the `captcha-verifier` SPI (`CaptchaVerifierSpi`, `CaptchaVerifierProvider`, factory) and its data classes. Vendors implement it; the verdict policy, not the verifier, decides pass/flag/block. Verifiers never throw for vendor problems; they return a `VerificationStatus`.
- `verifier/http/VendorHttp`: POST helper over Keycloak's shared HTTP client with a per-request timeout.
- `verifier/siteverify/SiteverifyVerifier`: shared base for vendors with a siteverify form API (secret + token in, `success` / `error-codes` / `challenge_ts` / `hostname` out). Subclasses supply params, error-code mapping and score.
- `verifier/turnstile/`: Cloudflare Turnstile (provider id `turnstile`).
- `verifier/recaptcha/`: reCAPTCHA Enterprise score keys (provider id `recaptcha-enterprise`). Its request URL carries the API key; never log the URL or an exception message that could contain it.
- `verifier/recaptcha/RecaptchaV3Verifier`: reCAPTCHA v3 through classic siteverify (provider id `recaptcha-v3`); score as given.
- `verifier/hcaptcha/`: hCaptcha (provider id `hcaptcha`); sends `sitekey`; the Enterprise risk score is inverted (1 - risk) so higher means human.
- `verifier/altcha/`: ALTCHA proof of work (provider id `altcha`), verified locally. `AltchaChallenges` implements the protocol: SHA-512 by default (`SHA-256` as a realm option); the salt carries `alg`, `expires`, `kid`, `action` and `max` and ends in `&` (so digits of the number cannot be read as a parameter); the signature is HMAC-SHA-512 over algorithm, salt, challenge and an `AltchaBinding`, under a key derived from the realm's HS512 key (`RealmHmacKeys`, through `KeyManager`; any enabled key verifies, so rotation keeps issued challenges valid). Verification rejects expiries beyond now + lifetime + 30 s skew, non-canonical or out-of-range numbers, and never throws. `AltchaSettings` holds algorithm, difficulty, lifetime and issuance limit (server defaults, realm overrides). `AltchaChallengeResource` serves `GET /realms/{realm}/bot-protection/altcha/challenge?action=` publicly: 404 unless the realm uses ALTCHA, 400 unless the action is known (`ExecutionConfig.knownActions`), 429 over the per-address limit. Each solution is accepted once (store `claimOnce`, fail closed, until expiry). Results carry `actionBound`, so `VerdictPolicy` treats a missing action as a mismatch. Other modules (native login) issue and verify through `AltchaVerifier.challenge/verify(..., AltchaBinding)`.
- `config/RealmVendorConfig`: reads and writes the realm's vendor config (realm attributes `_providerConfig.bot-protection.*`) and resolves vault references for sensitive keys.
- `config/MissingConfigCheck`: on `PostMigrationEvent` (after realm import), removes legacy attributes (`RealmVendorConfig.LEGACY_KEYS`: the old plain-text ALTCHA `hmac-key`) and logs a warning for each realm with an enabled CAPTCHA step in any flow and no `vendor`, and for each realm using `ext-bp-magic-link-form` when keycloak-magic-link is not installed. Registered from `BotProtectionAdminResourceProviderFactory.postInit`; never fails startup.
- `config/BotProtectionAdminResource`: the admin REST API below. `BotProtectionAdminResourceProviderFactory` mounts it through a dynamic proxy and `AdminAccess` calls the permission checks reflectively, because `AdminPermissionEvaluator` changed package in KC 26.3. Both are integration-tested on 26.0.8 and 26.8.3; keep it that way.
- `auth/CaptchaGate`: the CAPTCHA check every protected step shares. `prepare(form)` adds the widget loader script (`LoginFormsProvider.addScript`), template attributes and the vendor's CSP frame origins (`SecurityHeadersOptions.allowFrameSrc`); `verify(...)` returns a `Verdict`; `record(...)` adds `bp_*` event details and the `bp.verdict` / `bp.score` auth notes; `notConfigured(...)` fails closed with a 503 page.
- `auth/ExecutionConfig`: per-execution settings (`bp-mode`, `bp-action`, thresholds, max token age, vendor-error policy) shown in the flow editor.
- `auth/AbstractCaptchaForm`: wraps one of Keycloak's own login forms, built by its factory so each 26.x version keeps its own rendering and passkey handling. Prepares the widget on every submission, since the delegate re-renders its own form after a wrong password or unknown user and that page needs a fresh widget; then checks the CAPTCHA before delegating. A block re-renders through `challenge` (no brute-force count) and the delegate never runs. A cancel, or a passkey submission (WebAuthn fields, no username, no password), goes straight to the delegate (`bypassesCaptcha`, overridable). With a known user (re-authentication) a missing vendor config fails closed at submission rather than on render.
  - `BotProtectionUsernamePasswordForm` (`ext-bp-username-password-form`, wraps `auth-username-password-form`, action `login`).
  - `BotProtectionUsernameForm` (`ext-bp-username-form`, wraps `auth-username-form`, action `username`).
  - `BotProtectionResetCredentialsForm` (`ext-bp-reset-credentials-form`, wraps `reset-credentials-choose-user`, action `reset`). Overrides `bypassesCaptcha` to false: the forgot-password page has no passkey or cancel, so every submission is checked.
  - `BotProtectionMagicLinkForm` (`ext-bp-magic-link-form`, wraps keycloak-magic-link's `ext-magic-form` looked up at runtime, action `magic-link`). No bypass; overrides `authenticate` and `rerender` because the magic-link form sends the email on render when a username is already known: allowed only with a one-time pass (`MagicLinkPass`, auth note `bp.magic-link.pass`, written by every passing `AbstractCaptchaForm` submission with the normalized username and by the CAPTCHA step as `*`), consumed on every render and matched against the recipient; otherwise it renders `createLoginUsername()` itself. Its `action` drops the pass after the delegate sends, so refresh and Resend need a new CAPTCHA. The factory is always registered; without magic-link it returns `UnavailableStep` (503, event error `upstream_not_installed`) and `MissingConfigCheck` warns at startup.
- `auth/CaptchaStepAuthenticator` (`ext-bp-captcha-step`, action `verify`): a page with only the widget (`theme-resources/templates/bp-captcha.ftl`, form id `kc-bp-captcha-form`), for steps we don't wrap: email-sending steps, device-grant verification, or reset-credentials before Choose User where the inline form is not wanted.
- `auth/CaptchaRegistrationFormAction` (`ext-bp-registration`, action `register`): registration form action. A block calls `excludeOtherErrors()` so other actions' messages (e.g. "username already exists") are hidden; skipped in both `buildPage` and `validate` when the flow already identified a user.
- `theme-resources/resources/js/bot-protection/captcha.js`: renders the widget into the page's login-actions form; configured by its own query string. Works with any theme whose layout renders the server-side `scripts` list (base and keycloak.v2 do). ALTCHA needs a secure context (HTTPS or localhost) for Web Crypto; without one the script logs a console warning and the submission is blocked as tokenless.
- `auth/SendThrottleAuthenticator` (`ext-bp-send-throttle`): place right before an email-sending step. Per-user cooldown (per attempted username when the user doesn't exist) and a per-IP cap; a throttled request ends with Keycloak's own `forkWithSuccessMessage(EMAIL_SENT)` and sends nothing. Skips the return trip through the emailed link (`ACTION_TOKEN_USER` auth note). Monitor mode records without throttling.
- `auth/BotRiskCondition` (`ext-condition-bot-risk`): conditional authenticator that matches when an earlier CAPTCHA step flagged the attempt (`bp.verdict=FLAG`) or its lowest score (`bp.score`) is under `bp-score-below`. `bp-no-verdict` decides when no CAPTCHA ran; `bp-negate` does not invert that answer. `CaptchaGate.record` keeps the riskiest result in the notes (FLAG sticks, lowest score wins).
- `auth/directgrant/`: the password grant, which renders no page.
  - `DirectGrantGateExecutor` (`ext-direct-grant-gate`): a client-policy executor on `RESOURCE_OWNER_PASSWORD_CREDENTIALS_REQUEST`, which Keycloak raises before the direct-grant flow, so it covers every client whatever its flow override. Config `mode`, `allowed-clients`, `allowed-cidrs` (all set lists must match; none set denies everything). Answers `400 unauthorized_client` / `direct_grant_denied`; Keycloak writes the event. Monitor mode can only log, since executors get no event builder.
  - `DirectGrantRoleGateAuthenticator` (`ext-direct-grant-role-gate`): after Username Validation, before Password. Users without `bp-role` get the same response as a wrong password (401 before KC 26.6, 400 from 26.6, chosen from `Version.VERSION`) through `forceChallenge`, so no brute-force count. Unknown role: 503, both modes.
  - `Cidr`: IP-literal CIDR matching with no DNS.
- `metrics/BotProtectionMetrics`: Micrometer meters on the global registry (Keycloak's Quarkus Prometheus registry, served on the management port's `/metrics` with `metrics-enabled=true`): `keycloak_bot_protection_verdicts_total`, `..._verify_seconds`, `..._direct_grant_denied_total`, `..._send_throttled_total`. Labels are bounded (realm, provider ids, enum names); never add a label with user input. `micrometer-core` is `provided`.
- `store/`: the `bot-protection-store` SPI (`tryAcquire(key, limit, window)`, `putIfAbsent(key, ttl)` for throttles, `claimOnce(key, ttl)` for single-use keys, which fails closed).
  - `keycloak` (default): Keycloak's `SingleUseObjectProvider`, so it follows whatever backs that in the running server (Infinispan, remote Infinispan, or the database in 26.8+). Each rate-limit slot is a key; slots are checked with reads before writes so a saturated key costs reads only.
  - `memory`: node-local, opt-in (`KC_SPI_BOT_PROTECTION_STORE_PROVIDER=memory`), bounded (`..._MEMORY_MAX_ENTRIES`, default 100000); when full of live entries throttles fail open and `claimOnce` fails closed. Single-node or development use only.
- `policy/VerdictPolicy`: maps a `VerificationResult` plus `PolicyConfig` to a `Verdict` (PASS / FLAG / BLOCK with a `Reason`). Pure logic, unit-tested as a truth table.

## Realm configuration

Realm attributes `_providerConfig.bot-protection.<key>`, managed through the REST API rather than edited directly.

| Key | Notes |
|---|---|
| `vendor` | `turnstile`, `recaptcha-v3`, `recaptcha-enterprise`, `hcaptcha`, or `altcha` |
| `site-key` | public |
| `secret` | Turnstile, reCAPTCHA v3, hCaptcha; sensitive |
| `project-id` | reCAPTCHA Enterprise |
| `api-key` | reCAPTCHA Enterprise; sensitive |
| `algorithm`, `max-number`, `expires-seconds`, `challenge-rate-limit` | ALTCHA overrides of the server options (`AltchaSettings` ranges) |
| `hmac-key` | legacy, no longer used: a PUT with it answers 400; removed at startup and on PUT/DELETE |
| `hostnames` | comma-separated allowed hostnames |
| `send-remote-ip` | `true` or `false` |

Sensitive values are masked by our API, but Keycloak's own realm API returns all realm attributes to anyone who can view the realm. Store sensitive values as vault references (`${vault.<key>}`) where that matters; they are resolved only when a verifier runs.

## REST API

| Method | Path | Role | Description |
|---|---|---|---|
| GET | `/admin/realms/{realm}/bot-protection/config` | view-realm | `{vendor, config}`; sensitive values masked as `**secret**`, vault references shown as stored |
| PUT | `/admin/realms/{realm}/bot-protection/config` | manage-realm | replace; omitted keys removed; a masked value keeps the stored one; validated by the vendor's verifier; 400 with `{errors: [...]}`; admin event |
| DELETE | `/admin/realms/{realm}/bot-protection/config` | manage-realm | remove; protected flows then fail closed; admin event |
| GET | `/realms/{realm}/bot-protection/altcha/challenge?action=` | public | a new ALTCHA challenge; 404 unless the realm's vendor is `altcha`; 400 for an unknown action; 429 + `Retry-After` over the limit; `Cache-Control: no-store` |

## Theme contract

Every protected page gets the loader script automatically. Custom themes (Keycloakify, phasetwo-ui) can instead read these attributes: `captchaRequired`, `captchaVendor`, `captchaSiteKey`, `captchaAction`, `captchaScriptUrl`, `captchaFieldName`, `captchaParams` (vendor extras, e.g. ALTCHA's `challenge` path), `captchaLoaderScript` (the URL already added to `scripts`; a theme that renders its own widget should not also render it). Messages: `bpCaptchaFailed`, `bpNotConfigured`, `bpCaptchaTitle`, `bpCaptchaInstruction`, `bpContinue`. The CAPTCHA step's page is `bp-captcha.ftl`; Keycloakify themes need a page for that id (phasetwo-ui has one, in keycloak-themes). Keycloakify templates that insert `kcContext.scripts` get the widget on the other pages with no changes.

## Server configuration

| Env | Default |
|---|---|
| `KC_SPI_CAPTCHA_VERIFIER_TURNSTILE_SITEVERIFY_URL` | Cloudflare's siteverify URL (override for tests) |
| `KC_SPI_CAPTCHA_VERIFIER_TURNSTILE_TIMEOUT_MS` | 3000 |
| `KC_SPI_CAPTCHA_VERIFIER_RECAPTCHA_ENTERPRISE_BASE_URL` | `https://recaptchaenterprise.googleapis.com` (override for tests) |
| `KC_SPI_CAPTCHA_VERIFIER_RECAPTCHA_ENTERPRISE_TIMEOUT_MS` | 3000 |
| `KC_SPI_CAPTCHA_VERIFIER_RECAPTCHA_V3_SITEVERIFY_URL` | Google's siteverify URL (override for tests) |
| `KC_SPI_CAPTCHA_VERIFIER_RECAPTCHA_V3_TIMEOUT_MS` | 3000 |
| `KC_SPI_CAPTCHA_VERIFIER_HCAPTCHA_SITEVERIFY_URL` | `https://api.hcaptcha.com/siteverify` (override for tests) |
| `KC_SPI_CAPTCHA_VERIFIER_HCAPTCHA_TIMEOUT_MS` | 3000 |
| `KC_SPI_CAPTCHA_VERIFIER_ALTCHA_ALGORITHM` | `SHA-512` (or `SHA-256`) |
| `KC_SPI_CAPTCHA_VERIFIER_ALTCHA_MAX_NUMBER` | 100000 (difficulty; 1000 to 10000000) |
| `KC_SPI_CAPTCHA_VERIFIER_ALTCHA_EXPIRES_SECONDS` | 600 (challenge lifetime; 30 to 3600) |
| `KC_SPI_CAPTCHA_VERIFIER_ALTCHA_CHALLENGE_RATE_LIMIT` | 60 (challenges per address per minute per realm; 0 off) |
| `KC_SPI_BOT_PROTECTION_STORE_PROVIDER` | `keycloak`; or `memory` |
| `KC_SPI_BOT_PROTECTION_STORE_MEMORY_MAX_ENTRIES` | 100000 |

## Key Design Constraints

- Supports Keycloak 26.0 through current 26.x. The POM compiles against `keycloak.version` (the oldest supported, 26.0.x) so API missing on 26.0 fails the build; tests run on newer servers via `keycloak-test.version`. Do not subclass `UsernamePasswordForm`.
- Verify the CAPTCHA before any user lookup or password check. A failed CAPTCHA must not count toward brute-force lockout (`context.challenge`, never `failureChallenge`).
- Configuration errors (missing or rejected vendor keys) always fail closed, including in monitor mode. Vendor outages map to FLAG by default.
- No hard dependency on Infinispan; counters go through the store SPI.
- No dependency on keycloak-magic-link in either direction (compile, Maven or runtime); `ext-bp-magic-link-form` finds its form by provider id at runtime.
- This repository is public: no customer names, hostnames, IPs, realm or client names, or incident details anywhere, including commits and PRs.

## Test Infrastructure

- Unit tests run vendors against an in-process WireMock (`WireMockExtension`) with a plain Apache HTTP client.
- `TurnstileLiveTest` calls the real Turnstile endpoint with Cloudflare's documented test secrets; it runs only with `-Pintegration-tests` because it needs network access.
- `AbstractTestBase` starts Keycloak in a container; each integration test class must carry `@EnabledIfSystemProperty(named = "include.integration", matches = "true")`.
- The container runs with metrics enabled; `AbstractTestBase.metric(name, labels)` sums matching samples from `/metrics`. Meters outlive the per-test realms, so assert on the change, not the value.
- `BotProtectionAdminResourceTest` creates and deletes its realm per test. Get end-user tokens from the token endpoint directly: closing an admin `Keycloak` client ends the session behind its token.
- `AbstractTestBase` runs a WireMock server in the test JVM as the vendor stand-in and points the verifiers at it through `KC_SPI_CAPTCHA_VERIFIER_*` env vars (`host.testcontainers.internal`). Call `vendor.resetAll()` per test.
- The container has a file vault (`KC_VAULT=file`) holding `${vault.turnstile-secret}` for the `bp-flow` realm (`VaultSecretTest`), and imports `src/test/resources/realms/bp-startup-*.json` at startup so `MissingConfigCheckTest` can read the startup warning from the container log.
- `AbstractTestBase` also runs GreenMail as an SMTP server (`mail`), reachable from the container the same way; `SendThrottleTest` counts real emails and follows the emailed reset link.
- `auth/BrowserLogin` drives the browser flow over plain HTTP like a scripted attacker. It keeps its own cookie jar because Keycloak's session cookies are `Secure` and Java's CookieManager drops them over HTTP.
- `auth/FlowTestSupport` sets up the per-test realm (client, user `alice`, events, brute force, Turnstile against WireMock) and flow helpers. `UsernamePasswordFormTest`, `UsernameFormTest`, `ResetCredentialsFormTest` (with GreenMail; includes the known-user path and the emailed link), `MagicLinkFormTest`, `CaptchaStepTest` (browser and reset-credentials) and `RegistrationTest` are the "tokenless submission must fail" suites; every new protected path needs the same. `DeviceGrantTest` covers the device verification page (it accepts the consent page the device grant always shows). `DirectGrantTest` is the password-grant equivalent: it sets up client policies through the admin REST API and proves the gate answers before any password check.
- `web/CaptchaWidgetCypressTest` runs `src/test/e2e/cypress/e2e/widget.cy.js` in the `cypress/included` container (Electron; the image has no Chrome on ARM) against the shared Keycloak container, only with `-Pcypress-tests`. It creates one realm per vendor plus a CAPTCHA-step realm. The spec replaces each third-party vendor script with a fake that yields a known token, and WireMock accepts only that token, so a completed login proves the token got from the widget into the form; ALTCHA is solved for real in the browser. Electron is started with `--unsafely-treat-insecure-origin-as-secure` for the test origin (`ELECTRON_EXTRA_LAUNCH_ARGS`) because Web Crypto, which ALTCHA's solver needs, exists only in secure contexts. `src/test/e2e` is copied to the test classpath as `e2e`, which is where the container mounts it from; keep `package-lock.json` in sync with `package.json`.
- The integration-tests profile copies keycloak-magic-link (`magic-link-test.version`, never a project dependency) to `target/test-providers`, and `AbstractTestBase` adds it to the container's providers (`MAGIC_LINK_INSTALLED`). `-Dinclude.magic-link=false`, or a server older than 26.4 (magic-link 0.105 does not start on 26.0), leaves it out, which runs the not-installed tests instead of the magic-link ones.
- Javadoc runs on source before Lombok, so never put a Lombok-generated type (e.g. a `@Builder` class) in a method signature.

## Conventions

`@AutoService`, Lombok `@JBossLog` with printf-style logging, realm config under `_providerConfig.bot-protection.*`, server config via `Config.Scope` (`KC_SPI_*`), provider ids prefixed `ext-`. HTTP through Keycloak's `HttpClientProvider` with per-request timeouts. American English. No AI attribution in commits or PRs.

## Releases

`.github/workflows/release.yml` publishes to Maven Central on every merge to `main` that touches more than `.github/**`, `.editorconfig` or Markdown (and on a manual `workflow_dispatch`). It releases the pom's `x.y-SNAPSHOT` as `x.y`, tags `vx.y`, and moves `main` to `x.(y+1)-SNAPSHOT`, with `[ci skip]` commit messages. Merging anything else therefore cuts a release, so batch dependency updates. If a run deploys but fails to push, do not re-run it (Central refuses a second deploy of the same version): recreate the two version commits and the tag by hand and merge them with a `[ci skip]` message.
