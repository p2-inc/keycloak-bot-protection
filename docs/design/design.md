# keycloak-bot-protection: design

How the extension is built and why. User-facing settings, the REST API, events and metrics are documented in the [README](../../README.md); this document covers the architecture and the reasoning behind it. Network and geo signals, and stronger caller proof for the password grant (see [`direct-grant-future-options.md`](direct-grant-future-options.md)), are out of scope.

## Threat model

Credential stuffing tries one leaked password per account, usually from rotating residential IPs with only a handful of attempts per IP. The design follows from how those attacks behave:

- Scripts use raw HTTP against `/protocol/openid-connect/auth` and `/login-actions/authenticate` and never fetch the page's scripts, so no CAPTCHA token is ever produced. A CAPTCHA that only logs a failure, or that is checked after the password, stops nothing.
- Checking the password before the CAPTCHA means every bot request pays for a full password hash, which is what drives CPU load during a campaign. The CAPTCHA is verified first.
- Attackers move to whichever client or path is still open: an application client with the password grant enabled, then `admin-cli`, then `account-console` or `security-admin-console`. Protection bound through a per-client flow override leaves every other client on the realm default flow, so protection binds to the realm default.
- The password grant renders no page, so no CAPTCHA can cover it, and `client_id` travels in the POST body, so edge or WAF rules cannot cleanly target one client on `/token`. The control has to live in Keycloak.
- Teams often cannot turn the password grant off at once because a backend depends on it, so an interim gate (a role, a client allowlist, or source CIDRs) is needed.
- Per-user lockout and per-IP rate limits both miss low-and-slow stuffing, and successful stuffed logins are visible only in the event store, so every decision emits events.
- A failed CAPTCHA must not count toward brute-force lockout, or an attacker can lock real users out.
- A required CAPTCHA step that silently turns into a plain password form when its keys are missing is a fail-open trap.

## Goals and non-goals

Goals:

- Every login path in [Path coverage](#path-coverage) has either a CAPTCHA verified **before** any password hash or user lookup, or a gate or throttle where no page is rendered.
- Configuration errors fail closed. Vendor outages degrade to FLAG by default, and that is configurable.
- A monitor mode lets a realm roll out with verdicts recorded but nothing blocked.
- A failed CAPTCHA never counts toward brute-force lockout.
- Useful events and metrics for every decision.
- Runs on Keycloak 26.0 through current 26.x without per-version builds.
- No hard dependency on Infinispan.

Non-goals:

- Geo, ASN, or IP-reputation signals.
- Mobile app attestation.
- Per-user login history.
- Edge or WAF rules (documented, not shipped).
- Admin console UI beyond the stock flow editor and a REST config endpoint.

## Module and package layout

One jar, Java 21, parent `io.phasetwo:oss-parent`, Keycloak dependencies `provided`, providers registered with `@AutoService`.

```
io.phasetwo.keycloak.botprotection
  BotProtection                 constants: config keys, provider ids, event detail names
  verifier/                     CaptchaVerifierSpi, CaptchaVerifierProvider(Factory), data classes
  verifier/http/                POST helper with per-request timeouts
  verifier/siteverify/          shared base for siteverify-style vendors
  verifier/turnstile/           Cloudflare Turnstile
  verifier/recaptcha/           reCAPTCHA v3 siteverify, reCAPTCHA Enterprise
  verifier/hcaptcha/            hCaptcha (free and Enterprise score)
  verifier/altcha/              ALTCHA self-hosted proof of work (challenge + verify)
  policy/                       VerdictPolicy: maps a VerificationResult + execution config to a Verdict
  store/                        BotProtectionStoreSpi: rate-limit slots and single-use keys
  store/keycloak/  store/memory/
  auth/                         authenticators, form action, conditional authenticator, send throttle
  auth/directgrant/             direct-grant gate (client policy executor + authenticator)
  config/                       realm config model, admin REST resource, startup check
  metrics/                      Micrometer meters
src/main/resources/theme-resources/
  templates/bp-captcha.ftl      the standalone CAPTCHA step's page
  messages/messages_en.properties
  resources/js/bot-protection/  captcha.js, the widget loader (and ALTCHA solver)
```

## Verifier SPI

SPI name `captcha-verifier`, so server config looks like `KC_SPI_CAPTCHA_VERIFIER_<PROVIDER>_<KEY>`. It is a public SPI, so other extensions can add vendors. The verifier's job is only to talk to the vendor and normalize the answer. It makes no pass/fail decision; that is `VerdictPolicy`'s job.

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
    - `MISCONFIGURED`: the vendor rejected the configured secret or key.
  - `score`: normalized to 0.0–1.0, higher means more likely human, null when the vendor gives no score. hCaptcha Enterprise's risk score is inverted to fit.
  - `action`, `hostname`, `challengeTimestamp`, `vendorErrorCodes`, `latencyMillis`.

Vendor notes:

| Vendor | Endpoint | Score | Notes |
|---|---|---|---|
| Turnstile | `challenges.cloudflare.com/turnstile/v0/siteverify` | none | `idempotency_key`; returns action, hostname, cdata; documented always-pass and always-fail test keys |
| reCAPTCHA v3 | `www.google.com/recaptcha/api/siteverify` | 0.0–1.0 | Returns action and hostname |
| reCAPTCHA Enterprise | `recaptchaenterprise.googleapis.com/v1/projects/{project}/assessments` | 0.0–1.0 | API-key auth; `tokenProperties.valid` / `invalidReason` |
| hCaptcha | `api.hcaptcha.com/siteverify` | Enterprise only (inverted) | Free tier has no score |
| ALTCHA | none (local) | none | Server issues an HMAC-signed challenge with an expiry; verify recomputes locally; solutions are single-use via the store |

Turnstile, reCAPTCHA v3 and hCaptcha share `SiteverifyVerifier`, since all three take a form POST of secret and token and answer in the same shape. hCaptcha also sends `sitekey`, so tokens from another site key are rejected.

ALTCHA:

- **Protocol.** ALTCHA's SHA-256 scheme, compatible with its official widget: `challenge = SHA-256(salt + secret number)`, signed with HMAC-SHA256 under the realm's `hmac-key`. The salt carries `expires` and the page's `action` as parameters, so both are covered by the hash and the signature, and a solution for one page fails the action check on another.
- **Challenge endpoint.** `GET /realms/{realm}/bot-protection/altcha/challenge?action=`, public, 404 unless the realm uses ALTCHA. Issuing costs one hash and one HMAC and stores nothing.
- **Replay.** A solution is accepted once: the challenge goes into the store with `putIfAbsent` until it expires.
- **Key.** Generated on PUT when absent (32 random bytes). Because PUT replaces the whole config, a PUT that omits the key rotates it, which only invalidates outstanding challenges.
- **Widget.** `captcha.js` solves with Web Crypto starting at page load (about half a second at the default difficulty), so no third-party script or CSP origin is needed. Custom themes can use the official ALTCHA widget with the `challenge` path from `captchaParams`.
- **What it is.** Proof of work stops scripts that never run the page's JavaScript, which is how typical credential-stuffing tools operate, and makes every attempt cost CPU. It does not distinguish humans from bots the way a scoring vendor does: a determined attacker can solve challenges in code. There is no score, so the score thresholds and `ext-condition-bot-risk`'s score option do not apply.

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

Score-based blocking is off by default (block threshold 0.0). Realms enable it after reviewing their score distribution in monitor mode.

`mode` per execution:

- `enforce` (default) applies the table above.
- `monitor` downgrades every BLOCK to FLAG and records what would have happened (`bp_would_block=true`).

Monitor mode is the safe rollout path. Configuration errors fail closed even in monitor mode; `PUT /config` validation plus a startup warning for each realm that has a protected flow but no vendor config make that hard to hit by accident.

On FLAG, the authenticator sets auth note `bp.verdict=FLAG` (plus the score) and continues. `ext-condition-bot-risk` reads that note.

## Providers

Every provider id uses the `ext-` prefix. Each authenticator's help text says where it belongs in a flow, and the README says to bind flows as the **realm default** (browser, registration, reset credentials, direct grant), not as per-client overrides.

### `ext-bp-username-password-form`

This replaces the stock "Username Password Form" in the browser flow.

- **Implementation:** wraps Keycloak's own `auth-username-password-form`, obtained from its factory at runtime, rather than subclassing it. Subclassing would tie the extension to one version's constructor and passkey wiring (26.8 adds a session-taking constructor and a conditional-UI helper); delegation lets each 26.x server render and validate exactly as it normally does, with the CAPTCHA check placed in front.
- **`authenticate`:** adds the widget (loader script, attributes, CSP) to the form provider, then lets Keycloak's form render its stock page.
- **`action`:** CAPTCHA first, then the password.
  1. Read the token from the form.
  2. Verify it and apply the policy.
  3. On BLOCK, re-render with `captchaFailed` using `context.challenge(...)`, not `failureChallenge`, so brute-force detection does not count it. Emit a `LOGIN_ERROR` event with error `captcha_*`, and look up no user.
  4. On PASS or FLAG, call `validateUserAndPassword` as usual.
- **Passkey bypass:** a submission carrying WebAuthn fields and no password skips the CAPTCHA and goes to Keycloak's form. With no password there is nothing to stuff and no hash to pay for, and a fake WebAuthn field sent alongside a password is still checked, so servers whose form has no passkey support cannot be bypassed.

### `ext-bp-username-form`

The username-first variant. The CAPTCHA sits on the username step, which also limits enumeration. Same verify-first rule. Both forms share `AbstractCaptchaForm`; the passkey bypass requires both username and password to be absent, so a fake WebAuthn field cannot be used to probe usernames on servers whose form has no passkey support.

### `ext-bp-reset-credentials-form`

Wraps Keycloak's `reset-credentials-choose-user` (the forgot-password form) the same way, through `AbstractCaptchaForm`, with action `reset`. The CAPTCHA is verified before the user lookup, so a scripted request neither sends a reset email nor learns anything from the lookup. The page has no passkey sign-in or cancel button, so it overrides `bypassesCaptcha` to check every submission. Choose User skips its page when the user is already known (SSO cookie, the return trip through the emailed link, which sets the authenticated user before the flow runs); the delegate decides that as usual. A known user whose page does render (forgot password after the username step, or first-broker-login re-authentication) gets the CAPTCHA, and a missing vendor config fails closed at submission. `ext-bp-send-throttle` still belongs before Send Reset Email.

### `ext-bp-magic-link-form`

Wraps keycloak-magic-link's `ext-magic-form` through `AbstractCaptchaForm`, with action `magic-link`. There is no compile-time or Maven dependency in either direction: the factory looks the upstream factory up by provider id at runtime, as the other wrappers do for Keycloak's forms, and appends the upstream's config properties (cached in `postInit`) to the CAPTCHA ones, since both read the same execution config. Requirement choices match the upstream (required, alternative, disabled).

- **Not installed.** The factory is always registered. Without `ext-magic-form`, `create` returns `UnavailableStep`, which fails closed on both render and submission (503, event error `upstream_not_installed`, a warning per request), and `MissingConfigCheck` logs a startup warning for each realm whose flows use the step. Always registering keeps imported or exported flows valid and makes the failure visible instead of an "unknown authenticator" error.
- **Send on render.** The magic-link form sends the email from `authenticate` when the flow already knows the user or an attempted username. A passing (or flagged) check in an `AbstractCaptchaForm` or the CAPTCHA step records a one-time pass, auth note `bp.magic-link.pass`, holding the normalized submitted username (`*` from the CAPTCHA step, which has no username field). The wrapper's `authenticate` always consumes the note, and lets the delegate send on render only when the pass names the recipient: the flow's user (username or email) when there is one, otherwise the attempted username. Without a matching pass it renders `createLoginUsername()` itself, and it re-renders that way after a block. Its own `action` drops the pass after the delegate runs. So one solve allows one send, for one subject: a refresh of the waiting page, or a later non-CAPTCHA step that changes the username, needs a new CAPTCHA. `bp.verdict` keeps its meaning for `ext-condition-bot-risk`. A missing vendor config fails closed on render, not at submission, for the same reason.
- **Resend.** The waiting page (`view-email.ftl`) is rendered with the widget prepared, and `captcha.js` puts it in the page's only login-actions form, the Resend form. A Resend posts to this step's `action`, so it is a normal CAPTCHA-checked submission: with a token it sends again (to the attempted username), without one it is blocked and the username form is shown with the error.
- **No bypass.** A submission without a username falls back to the earlier step's username, so `bypassesCaptcha` is false.

Other magic-link variants (for example `ext-magic-active-org`) are not wrapped; `ext-bp-captcha-step` in front of them still works.

### `ext-bp-captcha-step`

A standalone interstitial that renders `bp-captcha.ftl` (widget only) and verifies on submit. Use it before email-OTP or other magic-link send steps, on the device-grant verification page flow, and anywhere a form this extension does not wrap needs protection. `requiresUser=false`.

### `ext-bp-registration`

A registration `FormAction`. `buildPage` adds the widget attributes. `validate()` verifies the token, and skips both rendering and validation when the user is already identified (for example, in post-broker registration), so the page and the validation always agree. Keycloak runs every form action's `validate()` and merges their errors, so a block calls `excludeOtherErrors()`: otherwise a tokenless request would still learn "username already exists" from the user-creation action.

### `ext-condition-bot-risk`

A conditional authenticator.

- **Match:** the condition matches when the verdict note is FLAG, or when the score is below a configured threshold. There is a negate option.
- **Use:** wrap an OTP or email-OTP sub-flow so a risky login steps up instead of being blocked.
- **No verdict:** when no CAPTCHA ran in this flow (for example, a passkey login), it does not match by default; this is configurable.
- **Config.** `bp-match-flag` (default on), `bp-score-below` (empty by default, so off), `bp-no-verdict` (`no-match` by default, or `match`), and `bp-negate`. Negate inverts the verdict-based answer only; the no-verdict answer is used as configured, so negating never turns "no CAPTCHA ran" into a step-up by accident.
- **Notes keep the riskiest result.** When several CAPTCHA steps run in one authentication session (or a user retries the form), a FLAG stays a FLAG and the lowest score is kept. Passing a later check does not clear an earlier warning.
- **Monitor mode pairs with it.** A check monitor mode would have blocked becomes a FLAG, so a realm can roll out with monitor mode plus this condition around OTP and step up exactly the logins enforce mode would block.

### Direct-grant gate

Direct grant has no page. Two cooperating pieces enforce the gate before any password hash:

- **`ext-direct-grant-gate` client-policy executor.**
  - **Trigger:** the `RESOURCE_OWNER_PASSWORD_CREDENTIALS_REQUEST` client-policy event. On 26.0 through current 26.x the token endpoint authenticates the client, checks that the client allows the grant, raises this event, and only then creates the authentication session and runs the direct-grant flow, so a denied request never reaches a password check or the brute-force counter.
  - **Why an executor:** client policies apply to every client matching the policy's condition (for example "any client"), regardless of per-client flow overrides. That closes the "attacker moves to another client" gap.
  - **Rule.** Config keys `mode` (`enforce` or `monitor`), `allowed-clients` and `allowed-cidrs`. A request passes only when it matches every list that is set; with neither set, every password grant is denied. CIDRs accept IP literals only (no DNS) and are validated when the client profile is saved. The address is Keycloak's view of the client IP, after its proxy settings.
  - **Answer.** `400 unauthorized_client` with description `direct_grant_denied` (RFC 6749 defines `unauthorized_client` for exactly this case). The executor has no access to the request's event builder, so Keycloak records the event itself: error `unauthorized_client`, with `direct_grant_denied` in the `reason` detail on 26.0 and in `client_policy_error_detail` on newer versions. Monitor mode logs each would-be denial at INFO (realm, client, address) because there is no event to annotate. Successful password grants already appear in the event store as `LOGIN` events with the client and address, which is the inventory to build allowlists from.
  - **Built-in alternative.** Keycloak's own `reject-ropc-grant` executor denies the grant outright. This executor adds the allowlists and monitor mode.
- **`ext-direct-grant-role-gate` authenticator.** Placed in the direct-grant flow after "Username Validation" and before "Password". It allows only users holding a configured role. A user lookup is cheap; the password hash is what the gate avoids.
  - A user without the role gets exactly the response a wrong password gets, so the gate is not an account-existence oracle by content. Keycloak changed that response from 401 to 400 in 26.6 ([keycloak#45812](https://github.com/keycloak/keycloak/issues/45812)), so the gate picks the status from the running server's version. It uses `forceChallenge`, which does not count toward brute-force lockout.
  - The gate skips the password hash, so a role-less existing user is answered faster than an unknown user (which gets Keycloak's dummy hash). This timing difference is accepted because avoiding the hash is the point; the executor, which runs before any lookup, has no such difference.
  - A missing or unknown role answers 503 and records `bp_reason=not_configured`, in both modes.
- **Docs:** the README covers disabling the grant on built-in clients (`admin-cli`, `account-console`, `security-admin-console`) where unused, the migration to authorization code with PKCE, and why edge rules cannot target `client_id` in a POST body.

### `ext-bp-send-throttle`

An authenticator placed immediately before an email-sending step (reset-credentials email, magic link, email OTP).

- **Cooldowns:** per-user and per-IP, in the store, with defaults of 60 s per user and N sends per IP per 10 minutes.
- **When throttled:** it renders the same "email sent" info page the real step would show, so the response does not reveal whether the account exists. Nothing is sent, and the flow stops there. It emits `SEND_*_ERROR` with `send_throttled`.
- **Store:** both counters use the configured store (default `keycloak`, which is cluster-wide).
- **Return trip:** following the emailed link re-runs the reset flow; the throttle recognizes it (`ACTION_TOKEN_USER` auth note, as Keycloak's own email step does) and lets it through uncounted.

## Store SPI

SPI name `bot-protection-store`. A small contract: `tryAcquire(key, limit, window)` for fixed-window rate limits and `putIfAbsent(key, ttl)` for single-use keys. Keys are namespaced by realm id and purpose.

| Id | Scope | Use |
|---|---|---|
| `keycloak` (default) | cluster-wide | built on Keycloak's `SingleUseObjectProvider` |
| `memory` | per node, bounded size | opt-in alternative; fails open when full of live entries |

Keycloak's `SingleUseObjectProvider` (public `server-spi`, identical in 26.0 and 26.8) already offers `putIfAbsent` with a lifespan, and is backed by Infinispan, remote Infinispan, or, from 26.8, the database. Building the default store on it means the extension follows whatever the running server uses, without its own cache or table. A rate limit of N per window is N slot keys each held for the window, checked with reads before any write, so a saturated key costs reads only. `KC_SPI_BOT_PROTECTION_STORE_PROVIDER` selects the store.

## Configuration

Two kinds of configuration: one vendor setup per realm, and policy settings per flow step.

**Per realm** (realm attributes `_providerConfig.bot-protection.*`), one vendor per realm:

| Key | Notes |
|---|---|
| `vendor` | `turnstile`, `recaptcha-v3`, `recaptcha-enterprise`, `hcaptcha`, `altcha` |
| `site-key` | public |
| `secret` | Turnstile, reCAPTCHA v3, hCaptcha; masked |
| `project-id`, `api-key` | reCAPTCHA Enterprise; `api-key` masked |
| `hmac-key` | ALTCHA; masked; generated on PUT if absent |
| `hostnames` | allowed hostnames in vendor responses; defaults to the realm's frontend hostname |
| `send-remote-ip` | default true |

Sensitive values: Keycloak's own realm API returns every realm attribute to anyone with view-realm, so masking in this extension's API protects only against casual display. Sensitive keys therefore also accept vault references (`${vault.<key>}`), resolved at verification time; the README recommends them.

Admin REST at `/admin/realms/{realm}/bot-protection/config`. `AdminPermissionEvaluator` moved package in Keycloak 26.3, which changed the `AdminRealmResourceProvider.getResource` signature; the provider is a dynamic proxy and permission checks are called reflectively, so one jar runs on 26.0 through current.

- GET masks secrets.
- PUT ignores masked values, validates through `CaptchaVerifierProvider.validate`, and returns 400 with the list of problems.
- DELETE clears the config.
- Every mutation emits an admin event.

**Per execution** (`ProviderConfigProperty`, typed wrapper with defaults):

| Key | Default |
|---|---|
| `bp-mode` | `enforce` |
| `bp-action` | provider-specific, e.g. `login`, `username`, `reset`, `magic-link`, `register`, `verify` |
| `bp-flag-threshold` | 0.5 |
| `bp-block-threshold` | 0.0 |
| `bp-max-token-age-seconds` | 300 |
| `bp-vendor-error-policy` | `flag` |

**Server-wide** (`Config.Scope`): HTTP timeouts, ALTCHA difficulty and challenge lifetime, store selection and memory-store size.

## Theme

The template attribute contract, set on every page the extension protects:

- `captchaRequired` (boolean)
- `captchaVendor`
- `captchaSiteKey`
- `captchaAction`
- `captchaScriptUrl`
- `captchaParams` (map, vendor extras, e.g. ALTCHA challenge URL)
- `captchaFieldName`: the form field the token is posted in. It is fixed per vendor, e.g. `cf-turnstile-response`.

Supporting pieces:

- **No template overrides for Keycloak's own pages.** `LoginFormsProvider.addScript` (public SPI since before 26.0; rendered by the base and keycloak.v2 layouts) adds a loader script from `theme-resources` that inserts the widget into the page's form, so the stock `login.ftl`, `login-username.ftl`, `login-reset-password.ftl` and `register.ftl` are used unchanged. Rendering replacement templates through `createForm` would lose the page-specific beans Keycloak sets for its own pages, and would drift from upstream markup across 26.x. Only the standalone CAPTCHA step has its own page, `bp-captcha.ftl`.
- **Keycloakify themes.** Templates that insert `kcContext.scripts` get the widget on the login, username, forgot-password and registration forms with no changes; they need a page for the `bp-captcha.ftl` id to support the CAPTCHA step.
- **CSP.** Keycloak's default realm headers include `frame-src 'self'`, which blocks vendor iframes. Protected pages add the vendor's origins to `frame-src` through `SecurityHeadersOptions.allowFrameSrc`, for that response only, so admins need not loosen CSP realm-wide. The default realm CSP has no `script-src`; a realm that adds one must allow the vendor origins itself (README).
- **ALTCHA.** The solver is served from the extension's theme resources, so no third-party origin is needed.

## Events and metrics

On the existing event types (`LOGIN`, `LOGIN_ERROR`, `REGISTER`, `REGISTER_ERROR`, `RESET_PASSWORD`, `SEND_RESET_PASSWORD_ERROR`, …), the extension adds these details:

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
- `upstream_not_installed` (a wrapped provider from another extension is missing)

Successful logins carry the verdict too, because successful stuffed logins are visible only in the event store.

The meters go to Micrometer's global registry, which Keycloak's Quarkus runtime backs with its Prometheus registry, so they appear on the management interface's `/metrics` when the server runs with `metrics-enabled=true`. Labels are bounded (realm, provider ids, enum names); no label carries user input.

| Prometheus name | Labels |
|---|---|
| `keycloak_bot_protection_verdicts_total` | `realm`, `vendor` (`none` when unconfigured), `path` (the step's default action, never the configured one, so the set is fixed: `login`, `username`, `reset`, `magic-link`, `verify` for the CAPTCHA step, `register`), `verdict`, `reason` |
| `keycloak_bot_protection_verify_seconds` (histogram, buckets 0.1 s to 5 s) | `realm`, `vendor`, `status`; only verifications that reached the vendor (or ALTCHA's local check) |
| `keycloak_bot_protection_direct_grant_denied_total` | `realm`, `gate` (`client_policy` or `role`), `reason`, `mode` |
| `keycloak_bot_protection_send_throttled_total` | `realm`, `limit` (`user` or `ip`), `mode` |

Monitor-mode would-be denials are counted with `mode="MONITOR"`. For the client-policy executor, which cannot write events in monitor mode, the metric and the INFO log line are the only record.

No tokens or secrets are ever logged; IPs are logged at debug only.

## Path coverage

| Path | Control |
|---|---|
| Browser username+password | `ext-bp-username-password-form` in realm default browser flow |
| Username-first | `ext-bp-username-form` |
| Registration | `ext-bp-registration` |
| Reset credentials | `ext-bp-reset-credentials-form` in place of Choose User (or `ext-bp-captcha-step` before it); `ext-bp-send-throttle` before send |
| Magic link | `ext-bp-magic-link-form` in place of keycloak-magic-link's Magic Link form (or `ext-bp-captcha-step` before it) |
| Email OTP and other magic-link send steps | `ext-bp-captcha-step` + `ext-bp-send-throttle` before the send step |
| Account / admin console | covered when the realm default browser flow is protected; docs on disabling unused built-in clients |
| Device grant | `ext-bp-captcha-step` in the flow behind the verification page, which runs the browser flow on every supported version |
| Direct grant | `ext-direct-grant-gate` executor + `ext-direct-grant-role-gate` |
| First/post-broker, refresh, client credentials, token exchange, CIBA | documentation only |

## Testing

Unit tests:

- `VerdictPolicy` truth table.
- Each vendor's response parsing, against an in-process WireMock.
- ALTCHA challenge and verification.
- Store implementations.

Integration tests (Testcontainers on `quay.io/phasetwo/keycloak-crdb`, matrix of 26.0, a middle 26.x, and the latest 26.x):

- A WireMock vendor endpoint covering pass, fail, low score, timeout, 5xx, and bad secret. Turnstile's real test keys are used in one smoke test.
- **The tokenless suite:** for every protected path, a tokenless POST with the *correct* password must fail, and must not increment the brute-force counter.
- Monitor mode allows and records `bp_would_block`.
- Missing config fails closed in both modes, and the startup warning names the realm.
- Direct-grant gate: deny, client allowlist, CIDR, role, and a per-client flow override that the executor still catches. `DirectGrantTest` proves a wrong password gets the gate's answer, not `invalid_grant`, and that the brute-force counter stays at zero.
- `ext-condition-bot-risk`, with Keycloak's Deny Access authenticator standing in for OTP inside the conditional sub-flow: a clean login skips it, and a vendor outage, a monitor-mode tokenless login, and a score under the condition's threshold all run it.
- Send throttle: no email sent and an identical response for existing and non-existing users.
- Events carry the details; metrics change as expected.

Cypress (per supported version): `CaptchaWidgetCypressTest` covers the login form with all five vendors, registration (Turnstile) and the CAPTCHA step page (ALTCHA), all on keycloak.v2. Third-party vendor scripts are replaced by fakes that yield a known token, and the vendor stand-in accepts only that token. ALTCHA is solved in the browser for real. The CSP header is asserted by the plain-HTTP integration tests. ALTCHA needs a secure context, because Web Crypto exists only there; real deployments serve logins over HTTPS, and the test marks its plain-HTTP origin as secure.

## Risks

- **Vendor outage:** with ERROR mapped to FLAG by default, an outage weakens protection instead of blocking logins. Pairing the CAPTCHA with `ext-condition-bot-risk` → OTP keeps a second barrier up during an outage.
- **Theme drift:** custom themes that do not render the server-side `scripts` list need their own widget integration through the attribute contract.
- **Passkey conditional UI** differs across 26.x; the forms delegate to Keycloak's own, so each version keeps its own behavior.
- **Score false positives:** start realms in monitor mode, read the score distribution from events and metrics, then enforce.
