# Direct grant: caller-proof options

This extension implements option 1 below, the direct-grant gate. The stronger options are described for context; they are not implemented here.

## Problem

The resource owner password credentials grant (direct grant) and SAML ECP render no page, so no CAPTCHA can ever run on them. A script can POST credentials to `/protocol/openid-connect/token` exactly as a first-party mobile or backend app does. Because `client_id` travels in the POST body, edge and WAF rules cannot cleanly target a single client on that endpoint. Any control therefore has to live in Keycloak, and the question is how Keycloak can tell a genuine first-party caller from a script.

## Options, weakest to strongest

### 1. Gate without caller proof (implemented)

Deny the grant outright, or allow it only when the client is on an allowlist, the authenticated user holds a role, or the source IP is inside configured CIDRs. Emit events with the decision.

- Strength: stops opportunistic use of clients that never needed the grant, and lets teams shrink the open surface while a backend still depends on it.
- Weakness: an allowlisted public client is still fully scriptable; CIDR allowlists only help for server-to-server callers.
- Cost: low; no client changes.

### 2. Shared secret or signed client assertion from the app

The app sends a static header or parameter, or authenticates as a confidential client (client secret or `private_key_jwt`).

- Strength: blocks naive scripts that only replay a browser or public-client request.
- Weakness: anything embedded in a distributed mobile or desktop binary can be extracted, so a motivated attacker recovers it once and reuses it everywhere. This is obscurity, not proof.
- Cost: low on the server; small app change. Reasonable only for genuinely server-side callers that can keep a secret, which are better served by confidential-client authentication anyway.

### 3. Platform attestation

The app obtains a token from the platform vendor proving the request comes from an unmodified build of the app on a genuine device, and sends it with the token request. Keycloak verifies it.

- Apple App Attest (iOS): the app generates a key attested by Apple, then signs per-request assertions over a server-issued challenge. Server verifies the attestation chain and assertion counters.
- Google Play Integrity (Android): the app requests an integrity token bound to a nonce; the server decrypts and verifies it (locally with keys from Play Console, or via Google's API) and checks app, device, and licensing verdicts.
- Strength: real cryptographic evidence of the calling app; resistant to secret extraction.
- Weakness: per-platform code paths and key management; a challenge or nonce round-trip before the token request; quota and availability dependence on Apple and Google; does not cover web, desktop, or rooted-device users who still need access; sideloaded or emulator testing needs a bypass that must not leak to production.
- Cost: high. Each mobile app integrates the vendor SDKs, and the server needs two verifiers plus a challenge endpoint.
- Possible shape: an `ext-direct-grant-attestation` verifier behind the same verdict model as the CAPTCHA verifier (PASS / FLAG / BLOCK / ERROR), a challenge REST endpoint, and per-client configuration of accepted platforms, bundle IDs, and package names.

### 4. Retire the grant: authorization code with PKCE

First-party apps move to the authorization code flow with PKCE in the system browser (ASWebAuthenticationSession on iOS, Custom Tabs on Android). Login then renders a page, so the CAPTCHA, passkeys, and every browser-flow control apply, and the direct grant can be disabled on the client.

- Strength: the correct long-term fix; aligns with OAuth 2.0 for Native Apps (RFC 8252) and the OAuth 2.0 Security BCP, which deprecates the password grant.
- Weakness: requires an app release and some UX change; backends that use the grant for service logins need confidential-client or token-exchange alternatives.
- Cost: falls on the app and its backends, not on Keycloak; the gate enforces the end state once the migration is done.

## Choosing

Option 4 is the long-term answer. Option 1 shrinks the exposed surface in the meantime. Option 3 fits a first-party native app that cannot move to option 4 soon and is under active attack on the direct grant.
