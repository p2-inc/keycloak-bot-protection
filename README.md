# keycloak-bot-protection

Bot and credential-stuffing protection for Keycloak. It checks a CAPTCHA on every login page Keycloak renders, before any user lookup or password check, and it adds gates and throttles to the paths that render no page: the password grant and email-sending steps.

This extension is developed by [Phase Two](https://phasetwo.io). It is source-available under the [Elastic License 2.0](COPYING); please consult the license for information regarding use.

## Contents

- [What it protects](#what-it-protects)
- [Compatibility](#compatibility)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Vendors](#vendors)
- [Realm configuration](#realm-configuration)
- [Flow steps](#flow-steps)
- [Rolling out with monitor mode](#rolling-out-with-monitor-mode)
- [Stepping up risky logins](#stepping-up-risky-logins)
- [The password grant](#the-password-grant)
- [Email send throttle](#email-send-throttle)
- [Themes](#themes)
- [Content Security Policy](#content-security-policy)
- [Events](#events)
- [Metrics](#metrics)
- [Server configuration](#server-configuration)
- [Migrating from the magic-link Turnstile steps](#migrating-from-the-magic-link-turnstile-steps)
- [Building and testing](#building-and-testing)
- [License](#license)

## What it protects

| Path | Step | What it does |
|---|---|---|
| Browser login, username and password on one page | `ext-bp-username-password-form` | Replaces Username Password Form. Checks the CAPTCHA, then the password. |
| Browser login, username first | `ext-bp-username-form` | Replaces Username Form. Checks the CAPTCHA before the username is looked up. |
| Forgot password (reset credentials) | `ext-bp-reset-credentials-form` | Replaces Choose User. Checks the CAPTCHA on the forgot-password form before the user is looked up or an email is sent. |
| Magic link sign-in (with [keycloak-magic-link](https://github.com/p2-inc/keycloak-magic-link)) | `ext-bp-magic-link-form` | Replaces Magic Link. Checks the CAPTCHA before the user is looked up and the link is emailed. |
| Any page this extension does not wrap (email OTP, device verification, other magic-link steps) | `ext-bp-captcha-step` | A page with only the CAPTCHA, placed in front of the step to protect. |
| Self-registration | `ext-bp-registration` | A registration form action. |
| Emails sent by a flow (reset password, magic link, email OTP) | `ext-bp-send-throttle` | Per-user cooldown and per-IP cap on sends. |
| Password grant (`grant_type=password`) | `ext-direct-grant-gate`, `ext-direct-grant-role-gate` | Allowlists by client and source address, or by user role, checked before the password. |
| Risk-based step-up | `ext-condition-bot-risk` | Runs a sub-flow (for example OTP) only when an earlier CAPTCHA check flagged the attempt. |

The design rules behind every step:

- **CAPTCHA before credentials.** A failed CAPTCHA never reaches the user lookup or the password hash, and it does not count toward brute-force lockout.
- **Configuration errors fail closed.** A protected step with no vendor configured, or with keys the vendor rejects, blocks the request in every mode, so a misconfiguration cannot silently turn protection off. At startup the server logs a warning for each realm whose flows contain a CAPTCHA step but that has no vendor configured.
- **Vendor outages flag by default.** If the vendor times out or is down, the attempt continues but is marked risky, so the bot-risk condition can step it up. This is configurable per step.

## Compatibility

Keycloak 26.0 through current 26.x. CI runs the full suite on 26.0, 26.4 and the latest 26.x release.

Themes: Keycloak's `keycloak.v2` login theme (and any FreeMarker theme whose layout renders Keycloak's `scripts` list) works with no changes. Other themes can use the [theme contract](#custom-themes).

## Installation

Copy `keycloak-bot-protection.jar` into Keycloak's `providers/` directory and rebuild or restart Keycloak.

The jar is published to Maven Central:

```xml
<dependency>
  <groupId>io.phasetwo.keycloak</groupId>
  <artifactId>keycloak-bot-protection</artifactId>
  <version>VERSION</version>
</dependency>
```

## Quick start

This protects the browser login of realm `myrealm` with Cloudflare Turnstile.

1. Create a Turnstile widget in the Cloudflare dashboard for your Keycloak hostname, and note the site key and secret.

2. Store the secret in Keycloak's vault (recommended, see [Realm configuration](#realm-configuration)) or pass it directly, and set the realm's vendor:

   ```sh
   curl -X PUT "https://auth.example.com/admin/realms/myrealm/bot-protection/config" \
     -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
     -d '{"vendor": "turnstile", "config": {"site-key": "0x4AAA...", "secret": "${vault.turnstile-secret}"}}'
   ```

3. In the admin console, open **Authentication**, duplicate the **browser** flow, and in the copy replace **Username Password Form** with **Username Password Form with CAPTCHA**. Open its settings (gear icon) and set **Mode** to `monitor` for now.

4. Bind the copy as the realm's **browser flow** (**Action → Bind flow**). Bind it as the realm default, not as a per-client override; see [Binding flows](#binding-flows).

5. Sign in. The login page now shows the Turnstile widget. Each login records `bp_*` details on its `LOGIN` or `LOGIN_ERROR` event. When the events show what you expect, set **Mode** to `enforce`.

## Vendors

One vendor per realm.

| Vendor | `vendor` | Keys | Score | Notes |
|---|---|---|---|---|
| Cloudflare Turnstile | `turnstile` | `site-key`, `secret` | none | Checks the action name and hostname Cloudflare returns. |
| Google reCAPTCHA v3 | `recaptcha-v3` | `site-key`, `secret` | 0.0 to 1.0 | Classic siteverify API. |
| Google reCAPTCHA Enterprise | `recaptcha-enterprise` | `site-key`, `project-id`, `api-key` | 0.0 to 1.0 | Score-based keys through the Assessments API. |
| hCaptcha | `hcaptcha` | `site-key`, `secret` | Enterprise only | The Enterprise risk score is inverted (1 - risk) so that higher always means more human. |
| ALTCHA | `altcha` | none required; see [ALTCHA](#altcha) | none | Proof of work, verified inside Keycloak. No third party sees your users. Needs HTTPS (see [ALTCHA and HTTPS](#altcha-and-https)). |

For vendors that return a score, scores below **Flag below score** (default 0.5) flag the attempt, and scores below **Block below score** (default 0.0, which never blocks) block it. Start without score blocking, look at the score distribution in events and metrics, then raise the block threshold if you need to.

## Realm configuration

The realm's vendor and keys are managed through a REST API, not through the flow editor, so every protected step in the realm uses the same keys.

| Method | Path | Role | Description |
|---|---|---|---|
| GET | `/admin/realms/{realm}/bot-protection/config` | `view-realm` | Returns `{vendor, config}`. Sensitive values are masked as `**secret**`; vault references are shown as stored. |
| PUT | `/admin/realms/{realm}/bot-protection/config` | `manage-realm` | Replaces the configuration. Keys left out are removed; a masked value keeps the stored one. The vendor's rules validate the request, and a rejected request answers 400 with `{"errors": [...]}`. Writes an admin event. |
| DELETE | `/admin/realms/{realm}/bot-protection/config` | `manage-realm` | Removes the configuration. Protected steps then fail closed. Writes an admin event. |
| GET | `/realms/{realm}/bot-protection/altcha/challenge?action=` | public | A new ALTCHA challenge. 404 unless the realm's vendor is `altcha`; 400 unless `action` is one the realm's CAPTCHA steps expect; 429 with `Retry-After` over the realm's issuance limit. |

Keys:

| Key | Vendors | Notes |
|---|---|---|
| `site-key` | all but ALTCHA | Public. |
| `secret` | Turnstile, reCAPTCHA v3, hCaptcha | Sensitive. |
| `project-id` | reCAPTCHA Enterprise | Google Cloud project id. |
| `api-key` | reCAPTCHA Enterprise | Sensitive. Restrict the key to the reCAPTCHA Enterprise API. |
| `algorithm` | ALTCHA | `SHA-512` (default) or `SHA-256`. See [ALTCHA](#altcha). |
| `max-number` | ALTCHA | Difficulty, 1000 to 10000000. Defaults to the server option. |
| `expires-seconds` | ALTCHA | Challenge lifetime, 30 to 3600. Defaults to the server option. |
| `challenge-rate-limit` | ALTCHA | Challenges one client address may fetch per minute, 0 to 600; 0 turns the limit off. Defaults to the server option. |
| `hostnames` | all | Comma-separated hostnames the vendor must report the token was solved on. When unset, the hostname of the request to Keycloak is expected. Vendor test keys report `example.com`, so add it while testing with them. |
| `send-remote-ip` | all but ALTCHA | Whether to send the client's IP address to the vendor with each check, which improves the vendor's risk signal. On unless set to `false`. |

**Use vault references for sensitive keys.** The values are stored as realm attributes (`_providerConfig.bot-protection.*`). This API masks them, but Keycloak's own realm API returns every realm attribute to anyone who can view the realm. Store sensitive values in Keycloak's [vault](https://www.keycloak.org/server/vault) and set the key to a reference such as `${vault.turnstile-secret}`; it is resolved only when a check runs. A reference that does not resolve counts as a missing key, so the protected steps fail closed.

## Flow steps

Each step has its own settings in the flow editor (the gear icon). The CAPTCHA steps share these:

| Setting | Key | Default | Meaning |
|---|---|---|---|
| Mode | `bp-mode` | `enforce` | `enforce` blocks failed checks. `monitor` lets them through as flagged and records `bp_would_block=true`. Missing or rejected vendor keys block in both modes. |
| Action | `bp-action` | per step | The action name the token must carry (Turnstile, reCAPTCHA, ALTCHA). Defaults: `login`, `username`, `reset`, `magic-link`, `verify`, `register`. |
| Flag below score | `bp-flag-threshold` | 0.5 | Scores below this flag the attempt. |
| Block below score | `bp-block-threshold` | 0.0 | Scores below this block it. 0.0 never blocks on score. |
| Max token age (seconds) | `bp-max-token-age-seconds` | 300 | Tokens solved longer ago are rejected. |
| On vendor error | `bp-vendor-error-policy` | `flag` | What a vendor timeout or outage becomes: `flag`, `block` or `pass`. |

### Username Password Form with CAPTCHA (`ext-bp-username-password-form`)

Replaces **Username Password Form** in a browser flow. It wraps the Keycloak form of the running server, so the page looks and behaves exactly as Keycloak's does, passkeys included, with the CAPTCHA added. A failed check re-renders the page with an error; the password is not checked and the brute-force counter does not move. Passkey sign-ins (no username or password submitted) skip the CAPTCHA.

When the user is already known (re-authentication), a missing vendor configuration blocks the submission rather than the page.

### Username Form with CAPTCHA (`ext-bp-username-form`)

Replaces **Username Form** in a username-first browser flow. The CAPTCHA is checked before the username is looked up, which also slows down username enumeration.

### Choose User with CAPTCHA (`ext-bp-reset-credentials-form`)

Replaces **Choose User** in the reset credentials flow, so the forgot-password form itself carries the CAPTCHA and cannot be scripted to send reset emails or probe for accounts. It wraps the Keycloak form of the running server, so the page looks and behaves as Keycloak's does. A failed check re-renders the form with an error; no user is looked up and no email is sent. This is the recommended way to protect reset credentials, with **Email Send Throttle** still right before **Send Reset Email**:

```
Reset credentials (copy)
├── Choose User with CAPTCHA     REQUIRED
├── Email Send Throttle          REQUIRED
├── Send Reset Email             REQUIRED
└── Reset Password               REQUIRED
```

When Keycloak already knows the user, Choose User skips its page as usual (a signed-in user, or the return trip through the emailed link), and no CAPTCHA is asked. When the page does render for a known user, for example **Forgot password** on the password step of a username-first flow, the CAPTCHA is checked as for anyone else, and a missing vendor configuration blocks the submission rather than the page.

### Magic Link with CAPTCHA (`ext-bp-magic-link-form`)

Replaces **Magic Link** (`ext-magic-form`) from the separate [keycloak-magic-link](https://github.com/p2-inc/keycloak-magic-link) extension, so its sign-in form carries the CAPTCHA and cannot be scripted to send login emails or create accounts. It wraps the magic-link form of the running server, looked up at runtime, so the page, the email and the step's own magic-link settings work as before; the step's settings show both the CAPTCHA settings and the magic-link ones. A failed check re-renders the form with an error; no user is looked up or created and no email is sent. Requirement can be **Required** or **Alternative**, as for Magic Link.

The magic-link form normally skips its page and sends the email at once when an earlier step already supplied the username (for example a username-first flow). This step allows that once per CAPTCHA solve, and only for the username the CAPTCHA was solved for: an earlier **Username Form with CAPTCHA** (or **Username Password Form with CAPTCHA**) allows one send to that user, and a **CAPTCHA Step** allows one send for the username entered right after it. In every other case, including a refresh of the "check your email" page or a later step that changed the username, it shows the username form with the CAPTCHA instead, so each email needs its own solved CAPTCHA.

The "check your email" page's **Resend** button also needs a new CAPTCHA: the widget is shown in the Resend form, and a resend with a solved CAPTCHA sends again. A resend without one (for example from a theme that hides the widget on that page) is not sent; the user is taken back to the username form with the CAPTCHA and an error, and can request the link from there.

keycloak-bot-protection does not depend on keycloak-magic-link. Without it installed, this step blocks every request with a 503 page and a `LOGIN_ERROR` event with error `upstream_not_installed`, and the server logs a startup warning for each realm whose flows use it.

### CAPTCHA Step (`ext-bp-captcha-step`)

A page with only the CAPTCHA and a Continue button. Put it in front of any step that this extension does not wrap:

- **Reset credentials, as a separate page:** before **Choose User**, if you prefer it to the inline form above.
- **Email OTP and other magic-link steps:** before the step that sends the email.
- **Device authorization grant:** in the browser flow (the realm's, or the device client's override). The device verification page runs that flow after the user enters the code, so the code alone gets no further than the CAPTCHA.
- **Any third-party login form** you want to protect.

It does not need a user, so it can be the first step of a flow.

### CAPTCHA (bot protection) (`ext-bp-registration`)

A registration form action. Add it to the **registration form** sub-flow of the registration flow. A failed check hides the other form errors, so a scripted request cannot learn whether a username or email is already taken. It is skipped when the flow has already identified the user, for example in post-broker registration.

### Binding flows

Bind protected flows as the realm defaults: **browser**, **registration**, **reset credentials** and **direct grant**. A per-client flow override applies only to that client, and an attacker can usually start the same login through another client of the realm, such as the built-in `account-console`. If you need per-client overrides, protect every flow that any client in the realm can reach.

## Rolling out with monitor mode

Monitor mode records what enforce mode would do without blocking anyone:

1. Configure the vendor, add the steps, and set **Mode** to `monitor` on each.
2. Watch `LOGIN` and `LOGIN_ERROR` events for `bp_would_block=true`, and the `keycloak_bot_protection_verdicts_total` metric by `reason`. Check that real users are not affected: a theme that hides the widget, a missing CSP origin or a hostname mismatch all show up here as `captcha_missing` or `captcha_mismatch`.
3. For score vendors, look at the `bp_score` distribution before setting a block threshold.
4. Switch each step to `enforce`.

Monitor mode does not cover configuration errors: a step with no vendor configured blocks in both modes.

## Stepping up risky logins

**Condition - bot risk** (`ext-condition-bot-risk`) is a conditional authenticator. It matches when an earlier CAPTCHA step in the same login flagged the attempt, so you can ask a suspicious login for a second factor instead of blocking it.

| Setting | Key | Default | Meaning |
|---|---|---|---|
| Match flagged attempts | `bp-match-flag` | on | Match when a CAPTCHA step flagged the attempt (low score, vendor error, or a monitor-mode check that enforce mode would have blocked). |
| Match scores below | `bp-score-below` | empty | Also match when the lowest score in this login is below this value. |
| When no CAPTCHA ran | `bp-no-verdict` | `no-match` | The answer when no CAPTCHA step ran in this login, for example a passkey sign-in. |
| Negate | `bp-negate` | off | Inverts the answer. Does not apply to the no-CAPTCHA answer. |

A login that runs several CAPTCHA checks keeps the riskiest result: a flag is never cleared by a later passing check, and the lowest score is kept.

A browser flow that steps up risky logins to OTP:

```
Browser flow (copy)
├── Cookie                                       ALTERNATIVE
└── forms                                        ALTERNATIVE
    ├── Username Password Form with CAPTCHA      REQUIRED
    └── risky                                    CONDITIONAL
        ├── Condition - bot risk                 REQUIRED
        └── OTP Form                             REQUIRED
```

This pairs well with monitor mode: run the CAPTCHA in monitor mode with this condition around OTP, and exactly the logins that enforce mode would block are asked for a second factor. It also keeps a barrier up during a vendor outage, which flags rather than blocks by default.

## The password grant

The password grant (`grant_type=password`, "direct access grants") takes a username and password in a single POST with no page, so there is nowhere to show a CAPTCHA. Credential-stuffing tools favor it for that reason. The best fix is to turn it off and move clients to the authorization code flow with PKCE. Where that is not possible yet, the extension offers two gates. Both answer before the password hash is computed.

### Turn it off where it is unused

Check **Direct access grants** under each client's **Capability config** and turn it off wherever it is not needed. Keycloak creates `admin-cli` in every realm with direct access grants enabled; outside the `master` realm it is rarely used. Also check `account-console` and `security-admin-console`, and any client created from an older template.

### Direct grant gate (`ext-direct-grant-gate`)

A client-policy executor. Keycloak runs client policies on every password grant before the direct-grant flow starts, whatever flow override a client has, so a gate here covers every client in the realm.

| Setting | Key | Meaning |
|---|---|---|
| Mode | `mode` | `enforce` denies; `monitor` only logs what would be denied (at INFO, with realm, client and address). |
| Allowed clients | `allowed-clients` | Client IDs that may use the password grant. Empty allows any client. |
| Allowed source CIDRs | `allowed-cidrs` | Client IP ranges that may use the grant, such as `10.0.0.0/8`. Empty allows any address. The address is the one Keycloak sees after its proxy settings. |

A request passes only when it matches every list that is set. With neither list set, every password grant is denied. A denied request gets `400 unauthorized_client` with description `direct_grant_denied`, and Keycloak records a `LOGIN_ERROR` event.

To set it up, create a client profile that holds the executor, and a client policy that applies the profile to all clients (**Realm settings → Client policies**), or through the admin REST API:

```sh
# Profile with the executor
curl -X PUT "https://auth.example.com/admin/realms/myrealm/client-policies/profiles" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"profiles": [{"name": "password-grant-gate", "executors": [{"executor": "ext-direct-grant-gate", "configuration": {"mode": "monitor", "allowed-clients": ["legacy-app"], "allowed-cidrs": ["10.0.0.0/8"]}}]}]}'

# Policy applying it to every client
curl -X PUT "https://auth.example.com/admin/realms/myrealm/client-policies/policies" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"policies": [{"name": "password-grant-gate", "enabled": true, "conditions": [{"condition": "any-client", "configuration": {}}], "profiles": ["password-grant-gate"]}]}'
```

Both calls replace the realm's whole list of profiles or policies; merge with what is already there. Successful password grants appear in the event store as `LOGIN` events with the client and IP address, which is the inventory to build the allowlists from before switching `mode` to `enforce`.

Keycloak also ships a `reject-ropc-grant` executor that denies the grant outright. Use it if no client needs the grant at all.

### Direct Grant Role Gate (`ext-direct-grant-role-gate`)

An authenticator for the direct grant flow. Place it after **Username Validation** and before **Password**. Only users holding the configured role (`bp-role`, a realm role or `client-id.role-name`) may use the grant. A user without the role gets the same response a wrong password gets, without the password being checked and without a brute-force count. A missing or unknown role answers 503 in both modes. `bp-mode` works as on the other steps.

### Why not an edge or WAF rule?

A WAF can rate-limit the token endpoint, but it cannot tell a legitimate client from an attacker using that client's id: the `client_id` travels in the POST body or the `Authorization` header, which most edge rules cannot match, and a public client's id is not a secret. Keycloak knows the authenticated client and, after its proxy settings, the real source address, which is why the gate lives there. Edge rate limits are still a useful extra layer.

## Email send throttle

**Email Send Throttle** (`ext-bp-send-throttle`) limits how often a flow sends email. Place it immediately before the step that sends: **Send Reset Email** in reset credentials, or a magic-link or email-OTP send step.

| Setting | Key | Default | Meaning |
|---|---|---|---|
| Mode | `bp-mode` | `enforce` | `monitor` records without throttling. |
| Per-user cooldown (seconds) | `bp-user-cooldown-seconds` | 60 | Minimum time between sends for one user, or for one attempted username when the user does not exist. |
| Sends per IP | `bp-ip-limit` | 5 | Sends one client IP may trigger per window. |
| IP window (seconds) | `bp-ip-window-seconds` | 600 | Length of the per-IP window. |

A throttled request gets Keycloak's usual "email sent" message and nothing is sent, so the response is the same for existing and unknown users. The return trip through the emailed link is not counted.

Counters go through Keycloak's single-use object store, so they are shared across the cluster in whatever way that store is (Infinispan, external Infinispan, or the database from Keycloak 26.8). A node-local store is available for single-node setups: `KC_SPI_BOT_PROTECTION_STORE_PROVIDER=memory`.

## Themes

### keycloak.v2 and FreeMarker themes

Every protected page gets a small loader script through Keycloak's `scripts` list, and the script inserts the vendor's widget into the page's form. Keycloak's own templates are used unchanged. Any theme whose layout renders the `scripts` list (Keycloak's `base` and `keycloak.v2` do) works with no changes. The CAPTCHA step uses its own page, `bp-captcha.ftl`, which the extension ships.

### Custom themes

A theme that renders its own widget (Keycloakify, a React login theme) can read these attributes, set on every protected page:

| Attribute | Meaning |
|---|---|
| `captchaRequired` | `true` on a protected page. |
| `captchaVendor` | The vendor id, such as `turnstile`. |
| `captchaSiteKey` | The site key. |
| `captchaAction` | The action the token must carry. |
| `captchaScriptUrl` | The vendor's widget script. |
| `captchaFieldName` | The form field the token must be posted in, such as `cf-turnstile-response`. |
| `captchaParams` | Vendor extras, such as ALTCHA's `challenge` URL. |
| `captchaLoaderScript` | The loader script URL, already in `scripts`. A theme that renders its own widget should not also load this. |

Messages: `bpCaptchaFailed`, `bpNotConfigured`, `bpCaptchaTitle`, `bpCaptchaInstruction`, `bpContinue`. A Keycloakify theme also needs a page for `bp-captcha.ftl`.

### ALTCHA

ALTCHA is a proof of work that Keycloak issues and verifies itself. Each challenge is bound to the protected step's action, expires after the realm's lifetime, is accepted once, and is signed with HMAC-SHA-512 under a key derived from the realm's HS512 key (**Realm settings → Keys**, the `hmac-generated-hs512` provider every realm has). There is no ALTCHA key to configure or protect.

- **Algorithm.** The proof of work uses SHA-512 by default, because CNSA 2.0 lists SHA-384 and SHA-512 for hashing. Set `algorithm` to `SHA-256` only for a client that cannot do SHA-512. The realm accepts only its configured algorithm, and the algorithm is part of the signed challenge, so a client cannot switch to a weaker one. The bundled widget script uses Web Crypto, which supports both; the ALTCHA protocol and its official widget support SHA-1, SHA-256 and SHA-512, and this extension accepts only the last two.
- **Difficulty.** `max-number` sets how many hashes a solver may need (half that on average). Native code solves the default 100000 in milliseconds, so raise it if you mostly face non-browser clients, and check that your slowest supported browsers still solve it quickly.
- **Rotating the key.** Add a new HS512 key provider with a higher priority. Keep the old one enabled (passive) for at least the challenge lifetime so that challenges already issued still verify; then disable or delete it. Each challenge names the key it was signed with.
- **Issuance limit.** Each client address may fetch `challenge-rate-limit` challenges per minute per realm (default 60); more answer 429. The limit uses the bot-protection store, one slot per challenge.
- **Replay.** Each solution is recorded until its challenge expires, in the bot-protection store. Use the default `keycloak` store in a cluster: the `memory` store is per node, so a solution could be used once per node, and it refuses solutions when full rather than accepting them twice.
- **From other extensions.** `AltchaVerifier.challenge(config, action, binding)` and `verify(config, request, binding)` issue and verify challenges without the HTTP endpoint, bound to a caller's context such as a native login transaction (`AltchaBinding.of(...)`). A solution verifies only with the binding it was issued for. See the class Javadoc.
- **Upgrading from a version with `hmac-key`.** The `hmac-key` setting is no longer used. A PUT that includes it answers 400, and the stored attribute is removed at startup and on the next PUT or DELETE. Challenges issued before the upgrade fail once and the page solves a new one.

### ALTCHA and HTTPS

ALTCHA solves its proof of work in the browser with Web Crypto, which browsers provide only in secure contexts: HTTPS, or `localhost`. Over plain HTTP on any other host the challenge cannot be solved, the script logs a console warning, and the submission is blocked as missing a token. Production sites use HTTPS already; this mostly affects test setups.

## Content Security Policy

Keycloak's default realm security headers include `frame-src 'self'`, which would block the vendors' iframes. Protected pages add the vendor's origins to `frame-src` on their own response, so you do not need to loosen the realm-wide policy.

Keycloak's default policy has no `script-src` or `connect-src`. If your realm adds them, allow the vendor's origins there too:

| Vendor | Origins |
|---|---|
| Turnstile | `https://challenges.cloudflare.com` |
| reCAPTCHA v3, reCAPTCHA Enterprise | `https://www.google.com`, `https://www.gstatic.com` |
| hCaptcha | `https://hcaptcha.com`, `https://*.hcaptcha.com` |
| ALTCHA | none; served by Keycloak |

## Events

CAPTCHA checks add details to Keycloak's own events (`LOGIN`, `LOGIN_ERROR`, `REGISTER`, `REGISTER_ERROR`, `RESET_PASSWORD`, `SEND_RESET_PASSWORD`, and so on), including successful ones, because a successful stuffed login is visible only in the event store.

| Detail | Meaning |
|---|---|
| `bp_vendor` | The vendor id. |
| `bp_verdict` | `PASS`, `FLAG` or `BLOCK`. |
| `bp_reason` | Why, such as `LOW_SCORE`, `MISSING` or `VENDOR_ERROR`. |
| `bp_status` | The vendor's answer: `VALID`, `INVALID`, `MISSING`, `ERROR` or `MISCONFIGURED`. |
| `bp_score` | The score, for vendors that return one. |
| `bp_mode` | `enforce` or `monitor`. |
| `bp_would_block` | `true` when monitor mode let through a check that enforce mode would have blocked. |
| `bp_latency_ms` | Time spent on the vendor call. |
| `bp_throttle` | Which send limit applied: `user` or `ip`. |

Blocked requests use these event errors: `captcha_missing`, `captcha_invalid`, `captcha_low_score`, `captcha_mismatch`, `captcha_vendor_error`, `captcha_not_configured`, `send_throttled`, and `upstream_not_installed` when **Magic Link with CAPTCHA** is used without keycloak-magic-link.

## Metrics

With Keycloak's metrics enabled (`--metrics-enabled=true`), these appear on the management port's `/metrics` endpoint:

| Metric | Labels |
|---|---|
| `keycloak_bot_protection_verdicts_total` | `realm`, `vendor`, `path` (`login`, `username`, `reset`, `magic-link`, `verify`, `register`: the step, by its default action), `verdict`, `reason` |
| `keycloak_bot_protection_verify_seconds` | `realm`, `vendor`, `status`; histogram buckets from 100 ms to 5 s |
| `keycloak_bot_protection_direct_grant_denied_total` | `realm`, `gate` (`client_policy` or `role`), `reason`, `mode` |
| `keycloak_bot_protection_send_throttled_total` | `realm`, `limit` (`user` or `ip`), `mode` |

Every label has a small, fixed set of values; none carries user input.

## Server configuration

Set through Keycloak's SPI options (environment variables shown).

| Variable | Default | Meaning |
|---|---|---|
| `KC_SPI_CAPTCHA_VERIFIER_<VENDOR>_TIMEOUT_MS` | 3000 | Per-request timeout for the vendor's API, where `<VENDOR>` is `TURNSTILE`, `RECAPTCHA_V3`, `RECAPTCHA_ENTERPRISE` or `HCAPTCHA`. |
| `KC_SPI_CAPTCHA_VERIFIER_ALTCHA_ALGORITHM` | `SHA-512` | ALTCHA proof-of-work hash: `SHA-512` or `SHA-256`. Realms can override it (`algorithm`). |
| `KC_SPI_CAPTCHA_VERIFIER_ALTCHA_MAX_NUMBER` | 100000 | ALTCHA difficulty (1000 to 10000000). Realms can override it (`max-number`). |
| `KC_SPI_CAPTCHA_VERIFIER_ALTCHA_EXPIRES_SECONDS` | 600 | ALTCHA challenge lifetime (30 to 3600). Realms can override it (`expires-seconds`). |
| `KC_SPI_CAPTCHA_VERIFIER_ALTCHA_CHALLENGE_RATE_LIMIT` | 60 | ALTCHA challenges per client address per minute per realm (0 to 600; 0 turns it off). Realms can override it (`challenge-rate-limit`). |
| `KC_SPI_BOT_PROTECTION_STORE_PROVIDER` | `keycloak` | Counter and replay store. `keycloak` is cluster-wide. `memory` is node-local and suits single-node or development setups only; when full it lets throttled requests through but refuses ALTCHA solutions. |
| `KC_SPI_BOT_PROTECTION_STORE_MEMORY_MAX_ENTRIES` | 100000 | Size cap for the `memory` store. |

The vendor endpoint URLs can be overridden for testing (`..._TURNSTILE_SITEVERIFY_URL`, `..._RECAPTCHA_V3_SITEVERIFY_URL`, `..._RECAPTCHA_ENTERPRISE_BASE_URL`, `..._HCAPTCHA_SITEVERIFY_URL`).

## Migrating from the magic-link Turnstile steps

[keycloak-magic-link](https://github.com/p2-inc/keycloak-magic-link) ships Cloudflare Turnstile steps of its own. See [docs/migrating-from-magic-link-turnstile.md](docs/migrating-from-magic-link-turnstile.md) for how they map to this extension and a step-by-step move.

## Building and testing

```sh
mvn clean install                                   # build, unit tests
mvn verify -Pintegration-tests                      # plus integration tests (needs Docker)
mvn verify -Pcypress-tests,integration-tests        # plus browser tests
mvn verify -Pintegration-tests -Dkeycloak-test.version=26.0.8   # against another Keycloak version
```

Integration tests run Keycloak in a container with a stand-in for each vendor's API. `docker compose up` starts a local Keycloak with the built jar at `http://localhost:8080` (admin / admin).

The build enforces Google Java formatting; run `mvn spotless:apply` before committing.

## License

Elastic License 2.0. See [COPYING](COPYING).
