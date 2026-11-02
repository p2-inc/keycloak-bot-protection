# keycloak-bot-protection: design

Status: draft v1, 2026-10-26. Refines `brief.md` using the decisions recorded there. Where this document and the brief's "Proposed shape" disagree, this document wins. Out of scope for v1: network and geo signals (`geo-signals-recommendation.md`) and direct-grant caller attestation (`direct-grant-future-options.md`).

## Goals and non-goals

Goals:

- Every login path in the brief's table has either a CAPTCHA verified **before** any password hash or user lookup, or a gate or throttle where no page is rendered.
- Configuration errors fail closed. Vendor outages degrade to FLAG by default, and that is configurable.
- A monitor mode lets a realm roll out with verdicts recorded but nothing blocked.
- A failed CAPTCHA never counts toward brute-force lockout.
- Useful events and metrics for every decision.
- Runs on Keycloak 26.0 through current 26.x without per-version builds.
- No hard dependency on Infinispan.

Non-goals for v1:

- Geo, ASN, or IP-reputation signals.
- Mobile app attestation.
- Per-user login history.
- Edge or WAF rules (we document them; we do not ship them).
- Admin console UI beyond the stock flow editor and a REST config endpoint.

## Module and package layout

One jar, Java 21, parent `io.phasetwo:oss-parent`, Keycloak dependencies `provided`, providers registered with `@AutoService`.

```
io.phasetwo.keycloak.botprotection
  BotProtection                 constants: config keys, provider ids, event detail names
  verifier/                     CaptchaVerifierSpi, CaptchaVerifierProvider(Factory), data classes
  verifier/turnstile/           Cloudflare Turnstile
  verifier/recaptcha/           reCAPTCHA v3 siteverify, reCAPTCHA Enterprise
  verifier/hcaptcha/            hCaptcha (free and Enterprise score)
  verifier/altcha/              ALTCHA self-hosted proof of work (challenge + verify)
  policy/                       VerdictPolicy: maps a VerificationResult + execution config to an Outcome
  store/                        BotProtectionStoreSpi: counters and single-use keys
  store/infinispan/  store/memory/  store/jpa/
  auth/                         authenticators, form action, conditional authenticator
  auth/directgrant/             direct-grant gate (client policy executor + authenticator)
  auth/throttle/                email-send throttle
  config/                       realm config model, admin REST resource
  events/                       event detail helpers, metrics
  theme/                        CSP augmentation, template attribute contract
src/main/resources/theme-resources/
  templates/                    bp-*.ftl pages and the bot-protection.ftl macro
  messages/messages_en.properties
  resources/js/altcha/          vendored ALTCHA widget (MIT), served locally
```

## Verifier SPI

SPI name `captcha-verifier`, so server config looks like `KC_SPI_CAPTCHA_VERIFIER_<PROVIDER>_<KEY>`. It is a public SPI, so customers can add vendors. The verifier's job is only to talk to the vendor and normalize the answer. It makes no pass/fail decision; that is `VerdictPolicy`'s job.

```java
public interface CaptchaVerifierProvider extends Provider {
  /** Vendor id, e.g. "turnstile". */
  String vendor();
  /** Attributes the theme needs to render the widget (script URL, site key, extra params). */
  WidgetSpec widget(VendorConfig config, String action);
  /** Calls the vendor. Never throws for vendor-side problems; returns status ERROR instead. */
  VerificationResult verify(VendorConfig config, VerificationRequest request);
  /** Validates realm config at PUT time; returns problems, empty when usable. */
  List<String> validate(VendorConfig config);
}
```

The SPI owns its own data classes (nothing is borrowed from Keycloak's private reCAPTCHA classes):

- `VerificationRequest`: token, expected action, remote IP (optional, controlled by config), expected hostnames, and a request id. The request id is used as Turnstile's `idempotency_key`.
- `VerificationResult`, with these fields:
  - `status`: one of
    - `VALID`: the vendor accepted the token;
    - `INVALID`: a bad, expired, or reused token, or the wrong site key;
    - `MISSING`: no token was submitted;
    - `ERROR`: timeout, 5xx, unreachable, or an unparseable response;
    - `MISCONFIGURED`: the vendor rejected our secret or key.
  - `score`: normalized to 0.0–1.0, higher means more likely human, null when the vendor gives no score. hCaptcha Enterprise's risk score is inverted to fit.
  - `action`, `hostname`, `challengeTimestamp`, `vendorErrorCodes`, `latencyMillis`.

Vendor notes:

| Vendor | Endpoint | Score | Notes |
|---|---|---|---|
| Turnstile | `challenges.cloudflare.com/turnstile/v0/siteverify` | none | `idempotency_key`; returns action, hostname, cdata; documented always-pass and always-fail test keys |
| reCAPTCHA v3 | `www.google.com/recaptcha/api/siteverify` | 0.0–1.0 | Returns action and hostname |
| reCAPTCHA Enterprise | `recaptchaenterprise.googleapis.com/v1/projects/{project}/assessments` | 0.0–1.0 | API-key auth; `tokenProperties.valid` / `invalidReason`; optional account defender later |
| hCaptcha | `api.hcaptcha.com/siteverify` | Enterprise only (inverted) | Free tier has no score |
| ALTCHA | none (local) | none | Server issues an HMAC-signed challenge with an expiry; verify recomputes locally; solutions are single-use via the store |

**As built (2026-10-27):** Turnstile, reCAPTCHA v3 and hCaptcha share `SiteverifyVerifier`, since all three take a form POST of secret and token and answer in the same shape. hCaptcha also sends `sitekey`, so tokens from another site key are rejected. ALTCHA:

- **Protocol.** ALTCHA's SHA-256 scheme, compatible with its official widget: `challenge = SHA-256(salt + secret number)`, signed with HMAC-SHA256 under the realm's `hmac-key`. The salt carries `expires` and the page's `action` as `?expires=…&action=…` parameters, so both are covered by the hash and the signature, and a solution for one page fails the action check on another.
- **Challenge endpoint.** `GET /realms/{realm}/bot-protection/altcha/challenge?action=`, public, 404 unless the realm uses ALTCHA. Issuing costs one hash and one HMAC and stores nothing.
- **Replay.** A solution is accepted once: the challenge goes into the store with `putIfAbsent` until it expires.
- **Key.** Generated on PUT when absent (32 random bytes). Because PUT replaces the whole config, a PUT that omits the key rotates it, which only invalidates outstanding challenges.
- **Widget.** `captcha.js` solves with Web Crypto starting at page load (about half a second at the default difficulty), so no third-party script or CSP origin is needed. Custom themes can use the official ALTCHA widget with the `challenge` path from `captchaParams`.
- **What it is.** Proof of work stops scripts that never run the page's JavaScript, which is what the stuffing attacks we have seen do, and makes every attempt cost CPU. It does not distinguish humans from bots the way a scoring vendor does: a determined attacker can solve challenges in code. There is no score, so the score thresholds and `ext-condition-bot-risk`'s score option do not apply.

HTTP goes through Keycloak's `HttpClientProvider`, with a per-request `RequestConfig` setting connect and read timeouts (default 3 s total, server-configurable). There is no retry inside the auth request. Vendors already make their tokens single-use; ALTCHA replay protection uses the store's `putIfAbsent`.

## Verdict policy

`VerdictPolicy` turns a `VerificationResult` plus execution config into one of four verdicts:

- `PASS`
- `FLAG`: allow, but record the risk in an auth note so a later step can react.
- `BLOCK`: re-render the page with an error; do not proceed.
- `ERROR`: treated according to the vendor-error policy.

Defaults:

| Result | Verdict |
|---|---|
| VALID, score ≥ flag threshold (default 0.5), action and hostname match, timestamp within max age (default 300 s) | PASS |
| VALID, block threshold (default 0.0, i.e. off) ≤ score < flag threshold | FLAG |
| VALID, score < block threshold | BLOCK |
| VALID but action or hostname mismatch, or timestamp too old | BLOCK |
| INVALID or MISSING | BLOCK |
| ERROR | per `vendor-error-policy`: `flag` (default), `block`, or `pass` |
| MISCONFIGURED, or realm vendor config absent or incomplete | BLOCK, always, including in monitor mode; not configurable |

`mode` per execution:

- `enforce` (default) applies the table above.
- `monitor` downgrades every BLOCK to FLAG and records what would have happened (`bot_would_block=true`).

Monitor mode is the safe rollout path.

On FLAG, the authenticator sets auth note `bp.verdict=FLAG` (plus the score) and continues. `ext-condition-bot-risk` reads that note.

## Providers

Every provider id uses the `ext-` prefix. Each authenticator's help text says where it belongs in a flow, and the README says to bind flows as the **realm default** (browser, registration, reset credentials, direct grant), not as per-client overrides.

### `ext-bp-username-password-form`

This replaces the stock "Username Password Form" in the browser flow.

- **Implementation (as built):** wraps Keycloak's own `auth-username-password-form`, obtained from its factory at runtime, rather than subclassing it. Subclassing would tie us to one version's constructor and passkey wiring (26.8 adds a session-taking constructor and a conditional-UI helper); delegation lets each 26.x server render and validate exactly as it normally does, with our check placed in front.
- **`authenticate`:** adds the widget (loader script, attributes, CSP) to the form provider, then lets Keycloak's form render its stock page.
- **`action`:** CAPTCHA first, then the password.
  1. Read the token from the form.
  2. Verify it and apply the policy.
  3. On BLOCK, re-render with `captchaFailed` using `context.challenge(...)`, not `failureChallenge`, so brute-force detection does not count it. Emit a `LOGIN_ERROR` event with error `captcha_*`, and look up no user.
  4. On PASS or FLAG, call `validateUserAndPassword` as usual.
- **Passkey bypass (as built):** a submission carrying WebAuthn fields and no password skips the CAPTCHA and goes to Keycloak's form. With no password there is nothing to stuff and no hash to pay for, and a fake WebAuthn field sent alongside a password is still checked, so servers whose form has no passkey support cannot be bypassed.

### `ext-bp-username-form`

The username-first variant. The CAPTCHA sits on the username step, which also limits enumeration. Same verify-first rule. As built, both forms share `AbstractCaptchaForm`; the passkey bypass requires both username and password to be absent, so a fake WebAuthn field cannot be used to probe usernames on servers whose form has no passkey support.

### `ext-bp-captcha-step`

A standalone interstitial that renders `bp-captcha.ftl` (widget only) and verifies on submit. Use it before "reset-credentials-choose-user", before magic-link or email-OTP send steps, on the device-grant verification page flow, and anywhere a form we do not own needs protection. `requiresUser=false`.

### `ext-bp-registration`

A registration `FormAction`. `buildPage` adds the widget attributes. `validate()` verifies the token, and skips both rendering and validation when the user is already identified (for example, in post-broker registration), so the page and the validation always agree. Keycloak runs every form action's `validate()` and merges their errors, so a block calls `excludeOtherErrors()`: otherwise a tokenless request would still learn "username already exists" from the user-creation action.

### `ext-condition-bot-risk`

A conditional authenticator.

- **Match:** the condition matches when the verdict note is FLAG, or when the score is below a configured threshold. There is a negate option.
- **Use:** wrap an OTP or email-OTP sub-flow so a risky login steps up instead of being blocked.
- **No verdict:** when no CAPTCHA ran in this flow (for example, a passkey login), it does not match by default; this is configurable.

As built (2026-10-28):

- **Config.** `bp-match-flag` (default on), `bp-score-below` (empty by default, so off), `bp-no-verdict` (`no-match` by default, or `match`), and `bp-negate`. Negate inverts the verdict-based answer only; the no-verdict answer is used as configured, so negating never turns "no CAPTCHA ran" into a step-up by accident.
- **Notes keep the riskiest result.** When several CAPTCHA steps run in one authentication session (or a user retries the form), a FLAG stays a FLAG and the lowest score is kept. Passing a later check does not clear an earlier warning.
- **Monitor mode pairs with it.** A check monitor mode would have blocked becomes a FLAG, so a realm can roll out with monitor mode plus this condition around OTP and step up exactly the logins enforce mode would block.
- **Tested** with Keycloak's Deny Access authenticator standing in for OTP inside the conditional sub-flow (`BotRiskStepUpTest`): a clean login skips it, and a vendor outage, a monitor-mode tokenless login, and a score under the condition's threshold all run it.

### Direct-grant gate

Direct grant has no page. Two cooperating pieces enforce the gate before any password hash:

- **`ext-direct-grant-gate` client-policy executor.**
  - **Trigger:** the `RESOURCE_OWNER_PASSWORD_CREDENTIALS_REQUEST` client-policy event, which fires before authentication.
  - **Modes:** `deny`, or `allow-if` with a client-id allowlist and source CIDRs.
  - **Why an executor:** client policies apply to every client matching the policy's condition (for example "any client"), regardless of per-client flow overrides. That closes the "attacker moves to another client" gap.
  - **On deny:** respond `invalid_grant` or `unauthorized_client` with an event.
- **`ext-direct-grant-role-gate` authenticator.** Placed in the direct-grant flow after "Username Validation" and before "Password". It allows only users holding a configured role. A user lookup is cheap; the password hash is what we avoid. Same events.
- **Docs:** the README covers disabling the grant on built-in clients (`admin-cli`, `account-console`, `security-admin-console`) where unused, the migration to authorization code with PKCE, and why edge rules cannot target `client_id` in a POST body.

As built (2026-10-27):

- **Event timing confirmed.** On 26.0 through current 26.x the token endpoint authenticates the client, checks that the client allows the grant, raises `RESOURCE_OWNER_PASSWORD_CREDENTIALS_REQUEST`, and only then creates the authentication session and runs the direct-grant flow. `DirectGrantTest.deniedBeforeThePasswordIsChecked` proves it on every CI version: a wrong password gets the gate's answer, not `invalid_grant`, and the brute-force counter stays at zero.
- **Executor rule.** Config keys `mode` (`enforce` or `monitor`), `allowed-clients` and `allowed-cidrs`. A request passes only when it matches every list that is set; with neither set, every password grant is denied. CIDRs accept IP literals only (no DNS) and are validated when the client profile is saved. The address is Keycloak's view of the client IP, after its proxy settings.
- **Executor answer.** `400 unauthorized_client` with description `direct_grant_denied` (RFC 6749 defines `unauthorized_client` for exactly this case). The executor has no access to the request's event builder, so Keycloak records the event itself: error `unauthorized_client`, with `direct_grant_denied` in the `reason` detail on 26.0 and in `client_policy_error_detail` on newer versions. Monitor mode logs each would-be denial at INFO (realm, client, address) because there is no event to annotate. Successful password grants already appear in the event store as `LOGIN` events with the client and address, which is the inventory to build allowlists from.
- **Built-in alternative.** Keycloak's own `reject-ropc-grant` executor denies the grant outright. Ours adds the allowlists and monitor mode.
- **Role gate answer.** A user without the role gets exactly the response a wrong password gets, so the gate is not an account-existence oracle by content. Keycloak changed that response from 401 to 400 in 26.6 (keycloak issue 45812), so the gate picks the status from the running server's version. It uses `forceChallenge`, which does not count toward brute-force lockout. The gate skips the password hash, so a role-less existing user is answered faster than an unknown user (which gets Keycloak's dummy hash); this timing difference is accepted because avoiding the hash is the point, and the executor, which runs before any lookup, has no such difference. A missing or unknown role answers 503 and records `bp_reason=not_configured`, in both modes.

### `ext-bp-send-throttle`

An authenticator placed immediately before an email-sending step (reset-credentials email, magic link, email OTP).

- **Cooldowns:** per-user and per-IP, in the store, with defaults of 60 s per user and N sends per IP per 10 minutes.
- **When throttled:** it renders the same "email sent" info page the real step would show, so the response does not reveal whether the account exists. Nothing is sent, and the flow stops there. It emits `SEND_*_ERROR` with `send_throttled`.
- **Store:** both counters use the configured store (default `keycloak`, which is cluster-wide).
- **Return trip (as built):** following the emailed link re-runs the reset flow; the throttle recognizes it (`ACTION_TOKEN_USER` auth note, as Keycloak's own email step does) and lets it through uncounted.

## Store SPI

SPI name `bot-protection-store`. A small contract:

```java
public interface BotProtectionStoreProvider extends Provider {
  /** Increments a fixed-window counter; returns the new count. */
  long increment(String key, Duration window);
  /** Returns true if the key was absent and is now set; false if it already existed. */
  boolean putIfAbsent(String key, Duration ttl);
}
```

Keys are namespaced by realm id and purpose. Implementations:

| Id | Selected when | Scope | Use |
|---|---|---|---|
| `infinispan` | Keycloak is running with Infinispan (probe: `InfinispanConnectionProvider` available) | cluster-wide | default when present |
| `memory` | Infinispan absent | per node, bounded size, approximate | per-request counters, ALTCHA replay |
| `jpa` | explicitly selected per purpose | cluster-wide, persisted | low-volume cooldowns only; never per-request login counters |

The default is chosen by `order()` after the probe; `KC_SPI_BOT_PROTECTION_STORE_PROVIDER` overrides it. Per-purpose override: `KC_SPI_BOT_PROTECTION_STORE_COOLDOWN_PROVIDER=jpa`.

The `jpa` store needs one table, `BP_COUNTER`, with columns realm id, key, count, and expiry, plus an `IDX_P2_` index, a dated Liquibase changelog, cleanup on realm removal, and a periodic purge of expired rows. Writes use upserts so CockroachDB has no read-then-write race.

**As built (2026-10-27):** Keycloak's own `SingleUseObjectProvider` (public `server-spi`, identical in 26.0 and 26.8) already offers `putIfAbsent` with a lifespan, and is backed by Infinispan, remote Infinispan, or, from 26.8, the database. The default store, `keycloak`, is built on it, so it uses Infinispan when the server does and the database when it does not, without our own cache or table. A rate limit of N per window is N slot keys each held for the window, checked with reads before any write. The separate `jpa` store was dropped as redundant; `memory` remains as an opt-in, node-local alternative. The Infinispan cache question below no longer applies.

Open item (superseded): the Infinispan implementation needs a cache. Options are defining a dedicated cache at runtime through the embedded cache manager, or reusing an existing cache with namespaced keys. Decide at scaffold time, after checking what the current 26.x cache configuration allows and how the Infinispan-removal work changes it.

## Configuration

Two kinds of configuration: one vendor setup per realm, and policy settings per flow step.

**Per realm** (realm attributes `_providerConfig.bot-protection.*`), one vendor per realm:

| Key | Notes |
|---|---|
| `vendor` | `turnstile`, `recaptcha-v3`, `recaptcha-enterprise`, `hcaptcha`, `altcha` |
| `site-key` | public |
| `secret` | Turnstile, reCAPTCHA v3, hCaptcha; masked |
| `project-id`, `api-key` | reCAPTCHA Enterprise; `api-key` masked |
| `hmac-key` | ALTCHA; masked; generated on first PUT if absent |
| `hostnames` | allowed hostnames in vendor responses; defaults to the realm's frontend hostname |
| `send-remote-ip` | default true |

Sensitive values: Keycloak's own realm API returns every realm attribute to anyone with view-realm, so masking in our API protects only against casual display. Sensitive keys therefore also accept vault references (`${vault.<key>}`), resolved at verification time; the README recommends them.

Admin REST at `/admin/realms/{realm}/bot-protection/config`. `AdminPermissionEvaluator` moved package in Keycloak 26.3, which changed the `AdminRealmResourceProvider.getResource` signature; the provider is a dynamic proxy and permission checks are called reflectively, so one jar runs on 26.0 through current.

- GET masks secrets.
- PUT ignores masked values, validates through `CaptchaVerifierProvider.validate`, and returns 400 with the list of problems.
- DELETE clears the config.
- Every mutation emits an admin event.

A later addition: `POST .../config/test`, which runs a siteverify with the vendor's test keys or a dry call to confirm the credentials work.

**Per execution** (`ProviderConfigProperty`, typed wrapper with defaults):

| Key | Default |
|---|---|
| `bp-mode` | `enforce` |
| `bp-action` | provider-specific, e.g. `login`, `register`, `reset`, `send` |
| `bp-flag-threshold` | 0.5 |
| `bp-block-threshold` | 0.0 |
| `bp-max-token-age-seconds` | 300 |
| `bp-vendor-error-policy` | `flag` |

**Server-wide** (`Config.Scope`): HTTP timeouts, memory-store size, purge interval.

## Theme

The template attribute contract, set on every page we render:

- `captchaRequired` (boolean)
- `captchaVendor`
- `captchaSiteKey`
- `captchaAction`
- `captchaScriptUrl`
- `captchaParams` (map, vendor extras, e.g. ALTCHA challenge URL)
- `captchaFieldName`: the form field the token is posted in. It is fixed per vendor, e.g. `cf-turnstile-response`.

Supporting pieces:

- **As built for the password form:** no template override. `LoginFormsProvider.addScript` (public SPI since before 26.0; rendered by the base and keycloak.v2 layouts) adds a loader script from `theme-resources` that inserts the widget into the page's form, so the stock `login.ftl` is used unchanged. Rendering our own `bp-login.ftl` through `createForm` would lose the page-specific beans Keycloak sets for its own pages. The standalone step still needs its own page.
- **Templates (original plan).** Pages ship in `theme-resources` with our own names (`bp-login.ftl`, `bp-login-username.ftl`, `bp-captcha.ftl`), derived from `keycloak.v2`'s equivalents, so they render under the base theme and any theme that extends it. Registration and reset use the stock templates plus the `bot-protection.ftl` macro (`<@bp.widget/>`), which a custom theme includes. Risk: our pages drift from upstream `keycloak.v2` markup across 26.x. Keep them minimal and cover them with a Cypress smoke test per supported version.
- **phasetwo-ui.** A Keycloakify component and page mappings for `bp-*` page ids, consuming the same attributes. Tracked as a separate PR in that repo. As built (2026-10-29): no component was needed. phasetwo-ui's template already inserts `kcContext.scripts`, so the loader renders the widget on its login, username and registration forms unchanged; the theme gained only a `bp-captcha.ftl` page (p2-inc/keycloak-themes#121). Checked in Chromium with ALTCHA and with Turnstile's test keys.
- **CSP.** Keycloak's default realm headers include `frame-src 'self'`, which blocks vendor iframes. Protected pages add the vendor's origins to `frame-src` through `SecurityHeadersOptions.allowFrameSrc`, for that response only, so admins need not loosen CSP realm-wide. The default realm CSP has no `script-src`; a realm that adds one must allow the vendor origins itself (README).
- **ALTCHA.** The widget is served from our theme resources, so no third-party origin is needed.

## Events and metrics

On the existing event types (`LOGIN`, `LOGIN_ERROR`, `REGISTER`, `REGISTER_ERROR`, `RESET_PASSWORD`, `SEND_RESET_PASSWORD_ERROR`, …), add these details:

- `bp_vendor`
- `bp_verdict`
- `bp_score`
- `bp_status`
- `bp_reason`
- `bp_mode`
- `bp_would_block`
- `bp_latency_ms`

Error strings:

- `captcha_missing`
- `captcha_invalid`
- `captcha_low_score`
- `captcha_mismatch`
- `captcha_vendor_error`
- `captcha_not_configured`
- `direct_grant_denied`
- `send_throttled`

Successful logins carry the verdict too, because successful stuffed logins are visible only in the event store.

Micrometer metrics (through Keycloak's Quarkus registry) carry labels for realm, vendor, verdict, and path (`login`, `username`, `register`, `reset`, `send`, `direct_grant`). They are:

- counter `keycloak_bot_protection_verdicts_total`;
- histogram `keycloak_bot_protection_verify_seconds`;
- counter `keycloak_bot_protection_direct_grant_denied_total`.

As built (2026-10-28): the meters go to Micrometer's global registry, which Keycloak's Quarkus runtime backs with its Prometheus registry, so they appear on the management interface's `/metrics` when the server runs with `metrics-enabled=true`. Names and labels:

| Prometheus name | Labels |
|---|---|
| `keycloak_bot_protection_verdicts_total` | `realm`, `vendor` (`none` when unconfigured), `path` (`login`, `username`, `verify` for the CAPTCHA step, `register`), `verdict`, `reason` |
| `keycloak_bot_protection_verify_seconds` (histogram, buckets 0.1 s to 5 s) | `realm`, `vendor`, `status`; only verifications that reached the vendor (or ALTCHA's local check) |
| `keycloak_bot_protection_direct_grant_denied_total` | `realm`, `gate` (`client_policy` or `role`), `reason`, `mode` |
| `keycloak_bot_protection_send_throttled_total` | `realm`, `limit` (`user` or `ip`), `mode` |

Monitor-mode would-be denials are counted with `mode="MONITOR"`. For the client-policy executor, which cannot write events in monitor mode, the metric and the INFO log line are the only record.

No tokens or secrets are ever logged; IPs are logged at debug only.

## Path coverage (v1)

| Path | Control |
|---|---|
| Browser username+password | `ext-bp-username-password-form` in realm default browser flow |
| Username-first | `ext-bp-username-form` |
| Registration | `ext-bp-registration` |
| Reset credentials | `ext-bp-captcha-step` before choose-user; `ext-bp-send-throttle` before send |
| Magic link / email OTP send | `ext-bp-captcha-step` + `ext-bp-send-throttle` before the send step |
| Account / admin console | covered when the realm default browser flow is protected; docs on disabling unused built-in clients |
| Device grant | `ext-bp-captcha-step` in the flow behind the verification page |
| Direct grant | `ext-direct-grant-gate` executor + `ext-direct-grant-role-gate` |
| First/post-broker, refresh, client credentials, token exchange, CIBA | documentation only |

## Testing

Unit tests:

- `VerdictPolicy` truth table.
- Each vendor's response parsing, with recorded fixtures.
- ALTCHA challenge and verification.
- Store implementations.

Integration tests (Testcontainers on `quay.io/phasetwo/keycloak-crdb`, matrix 26.0, a middle 26.x, and the latest 26.x):

- A WireMock vendor endpoint covering pass, fail, low score, timeout, 5xx, and bad secret. Turnstile's real test keys are used in one smoke test.
- **The tokenless suite:** for every protected path, a tokenless POST with the *correct* password must fail, and must not increment the brute-force counter.
- Monitor mode allows and records `bp_would_block`.
- Missing config fails closed in both modes, and the startup warning names the realm.
- Direct-grant gate: deny, client allowlist, CIDR, role, and a per-client flow override that the executor still catches.
- Send throttle: no email sent and an identical response for existing and non-existing users.
- Events carry the details.
- Store: memory and jpa (Infinispan in the default container).

Cypress (per supported version): the widget renders on each `bp-*` page and on registration under `keycloak.v2`, and the CSP header includes the vendor origins.

As built (2026-10-28): `CaptchaWidgetCypressTest` runs in CI on every matrix version. It covers the login form with all five vendors, registration (Turnstile) and the CAPTCHA step page (ALTCHA), all on keycloak.v2. Third-party vendor scripts are replaced by fakes that yield a known token, and the vendor stand-in accepts only that token. ALTCHA is solved in the browser for real. The CSP header is asserted by the plain-HTTP integration tests instead. ALTCHA needs a secure context, because Web Crypto exists only there; production logins run over HTTPS, and the test marks its plain-HTTP origin as secure.

## Plan and estimate

| Phase | Scope | Days |
|---|---|---|
| 1 | Scaffold on oss-parent, CI matrix, test harness, WireMock base | 2 |
| 2 | Verifier SPI, Turnstile, reCAPTCHA Enterprise, `VerdictPolicy`, realm config + REST | 4 |
| 3 | Username-password form, username form, captcha step, registration, theme pages, CSP, events | 5 |
| 4 | Store SPI (memory, infinispan, jpa), send throttle | 3 |
| 5 | Direct-grant executor + role gate | 2 |
| 6 | reCAPTCHA v3, hCaptcha, ALTCHA (incl. widget, replay) | 3 |
| 7 | `ext-condition-bot-risk`, metrics, tokenless suite across paths, Cypress | 3 |
| 8 | README, migration guide from magic-link Turnstile, phasetwo-ui component PR | 3 |
| | **Total** | **25** |

This is higher than the brief's 18–22 days because v1 now ships all five vendors, three store implementations, and the 26.0–26.x matrix.

## Risks

- **Vendor outage:** with ERROR mapped to FLAG by default, an outage weakens protection instead of blocking logins. Pairing the CAPTCHA with `ext-condition-bot-risk` → OTP keeps a second barrier up during an outage.
- **Template drift** in `bp-*` pages across 26.x and in customer themes; mitigated by keeping the pages minimal, the macro, and Cypress per version.
- **Passkey conditional UI** differs across 26.x; feature-probed, and the bypass is off when the feature is absent.
- **Score false positives:** start realms in monitor mode, read the score distribution from events and metrics, then enforce.
- **CockroachDB load from the `jpa` store:** restricted to low-volume cooldowns with upserts.

## Open items

1. ~~Infinispan store cache strategy.~~ Resolved 2026-10-27: the store is built on Keycloak's `SingleUseObjectProvider` (see Store SPI).
2. ~~Client-policy event timing for direct grant on 26.0 vs current.~~ Resolved 2026-10-27: the event is raised before the direct-grant flow on every supported version (see Direct-grant gate).
3. ~~Monitor mode and missing config.~~ Decided 2026-10-26: configuration errors fail closed in monitor mode too. `PUT /config` validation plus a startup warning for each realm that has a protected flow but no vendor config make it hard to hit by accident.
4. ~~Device-grant coverage depends on the verification page running the browser flow, so confirm this on 26.0.~~ Resolved 2026-11-02: it does on every supported version; `DeviceGrantTest` runs on 26.0.8, 26.4.7 and 26.8.1.
5. ~~`POST /config/test` in v1.~~ Decided 2026-10-26: deferred past v1; PUT-time validation covers most mistakes.

## Product decisions (2026-10-26)

- One CAPTCHA vendor per realm in v1; per-client or per-flow vendors may be added later if a customer needs them.
- Default thresholds: flag below 0.5, no score-based blocking (block threshold 0.0), max token age 300 s. Realms enable score blocking after reviewing their score distribution in monitor mode.
