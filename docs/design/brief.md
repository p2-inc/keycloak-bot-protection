# keycloak-bot-protection: design brief

Status: starting brief, 2026-10-26, with the decisions taken since. Everything committed here must be free of customer names, hostnames, IPs, account counts, realm or client names from any real deployment, and incident details. The lessons below are generalized from production credential-stuffing incidents Phase Two has handled.

## Goal

A standalone Phase Two Keycloak extension (Elastic License 2.0 like the other Phase Two extensions, never described as OSI open source) that gives every Keycloak login path some bot and credential-stuffing mitigation: a CAPTCHA where a page is rendered, and a gate or throttle where it is not. It must fail closed by default and be safe to roll out in a flag-only mode first.

## What production attacks taught us

- Attackers use raw HTTP scripting against `/protocol/openid-connect/auth` and `/login-actions/authenticate`, fetching no static assets, so no CAPTCHA token is ever produced. A CAPTCHA that only logs a failure, or that checks the token after the password, stops nothing.
- Checking the password before the CAPTCHA means every bot request pays a full password hash. That is what drives CPU during a campaign. Verify the CAPTCHA first.
- Attackers move to whichever client or path is still open within hours: an application client with the password grant on, then `admin-cli` direct grant on `/token`, then `account-console`, then `security-admin-console`. Protection bound by a per-client browser-flow override leaves every other client on the realm default flow. Bind to the realm default.
- The password grant renders no page, so no CAPTCHA can ever cover it. The `client_id` is in the POST body, so edge/WAF rules cannot cleanly target one client on `/token`. The control must be in Keycloak.
- Teams often cannot turn the password grant off immediately because a backend still depends on it. They need an interim gate: allow only a role, a client allowlist, or source CIDRs, then disable later.
- Stuffing is one password per account from rotating residential IPs (only a handful of attempts per IP), so per-user lockout and per-IP rate limits both miss it. Successful logins are only visible in the event store, so the extension should emit useful events.
- A failed CAPTCHA should not count toward brute-force lockout, or the attacker can lock out real users.
- When the vendor keys are missing, a "REQUIRED" CAPTCHA step that silently becomes a plain password form is a fail-open trap.

## Prior art to learn from, not copy

- keycloak-magic-link ships Cloudflare Turnstile authenticators. Its password form verifies the token after the password check, which is the pattern this extension avoids. Magic-link keeps its own providers; this extension ships a migration guide from them (see Decisions).
- Upstream Keycloak 26.8 ships reCAPTCHA v2/v3/Enterprise for registration only (`RegistrationRecaptcha*`), and has no login CAPTCHA and no rate limiter. Do not depend on its private `RecaptchaAssessmentRequest/Response` classes.

## Login paths

| Path                                     | CAPTCHA?                                             | In-Keycloak control                                                                                                                        | Needs edge   |
| ---------------------------------------- | ---------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ | ------------ |
| Browser username+password                | yes, verify before password                          | fail-closed form, realm default flow                                                                                                       | flood limits |
| Username-first                           | yes, on the username step (also limits enumeration)  | same                                                                                                                                       | same         |
| Registration                             | yes                                                  | form action; skip identified users in `validate()` too                                                                                   | same         |
| Reset credentials                        | yes, before choose-user                              | per-user/IP email-send cooldown                                                                                                            | same         |
| Magic link / email OTP send              | yes, step before the send                            | send throttle                                                                                                                              | same         |
| First/post-broker login                  | low value                                            | rely on IdP; throttle verification email                                                                                                   | -            |
| Account / admin console                  | only if CAPTCHA is in the realm default browser flow | disable unused built-in clients                                                                                                            | path rules   |
| AIA, refresh                             | not needed                                           | refresh rotation                                                                                                                           | -            |
| Device grant                             | verification-page login only                         | short code TTL, poll interval                                                                                                              | yes          |
| Direct grant (ROPC), SAML ECP            | no page                                              | client policy reject, or a direct-grant gate (deny / role / client / CIDR allowlist / require a token param from a first-party mobile SDK) | yes          |
| Client credentials, token exchange, CIBA | no                                                   | confidential clients, JWT client auth, client policies                                                                                     | yes          |

## Proposed shape (starting point, refine it)

- Vendor SPI `ext-captcha-verifier`: Turnstile, reCAPTCHA v3 siteverify, reCAPTCHA Enterprise, hCaptcha, optionally ALTCHA (self-hosted proof of work). Returns a verdict PASS / FLAG / BLOCK / ERROR with score, action, hostname, timestamp. Own data classes.
- Providers: CAPTCHA username-password form (verify first, passkey bypass), CAPTCHA username form, standalone CAPTCHA step, registration form action, `ext-condition-bot-risk` (step up to OTP instead of hard block), direct-grant gate, email-send throttle, events and metrics carrying verdict and score.
- Config: vendor credentials once per realm (realm attributes, secret masked); per-execution action, thresholds, vendor-error policy. Fail closed by default; FLAG mode for rollout.
- Theme: one attribute contract (`captchaRequired`, `captchaVendor`, `captchaSiteKey`, `captchaAction`), an FTL macro, a Keycloakify component for keycloak-themes / phasetwo-ui, and CSP `script-src`/`frame-src` guidance.
- Tests: Testcontainers with a WireMock verify endpoint, Turnstile's always-pass/always-fail test keys, a "tokenless POST with the right password must fail" suite across every path, direct-grant gate cases, Cypress for widget rendering.
- Rough effort 18-22 days. Risks: theme/CSP adoption, `UsernamePasswordForm` churn across KC versions (constructor changed in 26.8; passkey conditional UI), vendor outage plus fail-closed equals login outage, score false positives, migrating existing Turnstile flows.

## Open question: network and geo signals

Evaluate Keycloak-GeoAware (https://b2-code.github.io/Keycloak-GeoAware/usage/ip_authenticator/ and the rest of its docs): its IP authenticator and any geo/ASN/impossible-travel features. Decide whether those belong in this extension (as additional risk signals feeding `ext-condition-bot-risk`, e.g. datacenter/ASN, country, new-device, IP reputation) or in a separate extension, and whether we would integrate with, depend on, or reimplement it. Check its license, maintenance, Keycloak version support, and data sources (MaxMind GeoLite2 licensing, update mechanics). Write the recommendation into `docs/design/` before building.

## Conventions

Follow the Phase Two extension conventions and `oss-parent` for the build. American English. No AI attribution in commits or PRs. Open PRs, never push directly to main.

## Decisions (2026-10-26)

These were settled in review and supersede the "Proposed shape" section above where they conflict. The refined design is in `design.md`.

- **Keycloak support:** 26.0 through current 26.x. Do not subclass `UsernamePasswordForm`; own the form logic (composing upstream helpers where stable) so constructor and passkey-UI churn across 26.x does not break us. CI matrix: 26.0, latest 26.x, and one in between.
- **Vendors:** all five in v1 behind one verifier SPI (Turnstile, reCAPTCHA Enterprise, reCAPTCHA v3 siteverify, hCaptcha, ALTCHA). Build and test Turnstile and reCAPTCHA Enterprise first, then the rest in the same release.
- **Vendor-error policy:** a vendor ERROR (timeout, 5xx, unreachable) maps to FLAG by default, configurable per execution to BLOCK (strict fail-closed) or PASS. A configuration error (missing or invalid site key or secret) always fails closed and is not configurable; a realm must never silently drop to a plain password form.
- **Counter and throttle state:** a pluggable counter-store SPI. Use Infinispan when the server is running with Infinispan caches; otherwise fall back to a node-local in-memory store (approximate, per pod, zero cost to an attacker). A JPA-backed store is available only for low-volume, accuracy-sensitive state such as email-send cooldowns, never for per-request login counters. Redis is a possible later implementation.
- **Direct grant:** v1 ships the gate only (deny, or allow by client, role, or source CIDR) plus guidance to migrate first-party apps to authorization code with PKCE. Stronger caller proof is captured as future work in `direct-grant-future-options.md`.
- **keycloak-magic-link:** no dependency in either direction. Magic-link keeps its own Turnstile providers; this extension instead ships a migration guide from them.
- **Themes:** the base Keycloak login theme (`keycloak.v2`) and phasetwo-ui at launch.
- **Network and geo signals:** deferred, not in v1. `geo-signals-recommendation.md` records the evaluation and the shape to use if they are added later; no dependency on Keycloak-GeoAware.
- **Packaging:** standalone until proven; not bundled into the Phase Two image or containers yet. Java package `io.phasetwo.keycloak.botprotection`, revisited in the GeoAware recommendation if geo signals land here.
