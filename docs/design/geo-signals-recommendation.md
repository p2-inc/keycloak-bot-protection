# Network and geo signals: recommendation

Status: recommendation accepted in part, 2026-10-26. Answers the "Open question: network and geo signals" in `brief.md`. Decision: no GeoAware dependency, and network/geo signals are deferred out of v1. The "Proposed shape" below is the plan if and when they are added.

## Summary

- Do not depend on, bundle, or wrap Keycloak-GeoAware. Borrow some of its design ideas (its Apache-2.0 license permits that), but write our own implementation.
- Put **stateless network signals** in this extension: country, ASN, datacenter/hosting ASN, and operator-supplied IP and CIDR lists. They feed `ext-condition-bot-risk` through a pluggable signal SPI. Every lookup is local, with no network call in the authentication path.
- Leave **stateful per-user signals** to a separate, optional extension later: login history, new device, new location, impossible travel, and new-login notification emails. They need persisted personal data, add writes to every login, and protect against account takeover rather than bots.
- Default to IP databases whose licenses allow redistribution (DB-IP Lite or IPinfo Lite, in MMDB format). Support MaxMind GeoIP2 and GeoLite2 only from a file the operator supplies. Never ship GeoLite data in a Phase Two image without a commercial redistribution license.
- Keep the name `keycloak-bot-protection`. Stateless network reputation is a bot signal, and the stateful features that would stretch the name go elsewhere.

## What GeoAware is

Facts as of 2026-10-26, from the project docs (https://b2-code.github.io/Keycloak-GeoAware/) and repository (https://github.com/B2-Code/Keycloak-GeoAware).

- **Features:**
  - An IP authenticator and a device authenticator. Each combines a condition (always, IP change, unknown IP, unknown location, never) with an action (notification email, deny, log, disable user).
  - Five conditional authenticators: IP change, unknown IP, unknown location, device change, unknown device.
  - A location condition that allows or denies by country or continent.
  - Token mappers that add geo and user-agent claims.
  - A required login-tracker event listener.
  - English and German notification emails.
- **What it lacks:** ASN or datacenter detection, impossible travel or velocity checks, IP reputation, admin UI, REST API.
- **Device identity:** taken from the User-Agent header only.
- **Storage:** JPA tables with a Liquibase changelog hold per-user login history (IP, city, coordinates, user agent; 7-day retention by default) and a GeoIP lookup cache. It does not use Infinispan.
- **Data sources:** MaxMind local file, MaxMind local file with in-process auto-download, MaxMind web service, IPinfo web service. Only City data is used; ASN, ISP, and anonymous-IP data are not.
- **License:** Apache-2.0.
- **Keycloak support:**
  - v1.1.0 (latest, June 2026) requires 26.6 or later, because it uses an API introduced in 26.6.
  - v1.0.0 claims 26.0 or later but has known bugs.
  - It targets Java 21.
- **Maintenance:**
  - It is a small project: about 22 stars and about 158 commits.
  - The last commit was in July 2026, and most recent commits are dependency bots.
  - Renovate PRs (including a Keycloak 26.8 bump) and a community feature PR have gone unmerged for months.
  - Several bug reports that block login or startup have no maintainer response.

## Why not integrate or depend on it

1. **Version floor.** We support Keycloak 26.0 through current 26.x. The current GeoAware release supports only 26.6 and later.
2. **Reliability in the authentication path:**
   - **Open bugs:**
     - An NPE on private or proxy IPs blocks login and is logged as a credential failure.
     - The auto-download provider crashes at startup.
   - **Synchronous network calls:** the web-service providers make network calls during `authenticate` with no configured timeouts.
   - **No miss caching:** lookups that fail are not cached, so each one is retried on the next login.
   - **Inconsistent failure handling:** network errors fail open silently, while a missing field fails closed.
3. **Write amplification.** Every login writes a history row and may write a cache row. On a CockroachDB backend under a credential-stuffing campaign, that adds database load exactly when we are trying to remove it.
4. **Classpath risk.** It shades geoip2, ipinfo, commons, and GeoTools without relocating them, so it can conflict with other providers in the same Keycloak.
5. **Wrong signals for our threat.** It offers City data only, with no ASN, datacenter, or reputation data.
6. **Licensing exposure.** It nudges operators toward GeoLite2, which does not fit a hosted service (see below).

## Signals and where they belong

| Signal | Value against credential stuffing | State | Home |
|---|---|---|---|
| Datacenter / hosting ASN | Medium. Catches cloud-hosted scripts; misses residential proxies | none | this extension |
| Country / continent allow or deny | Low to medium. Useful for single-region user bases | none | this extension |
| Operator IP / CIDR allow and deny lists, including feeds of known-bad IPs | Medium, if the operator has a feed | none (file or realm config) | this extension |
| Anonymizer / VPN / Tor flags | Medium. Needs a commercial or Tor-exit list source | none | this extension, optional provider |
| Per-IP and per-subnet attempt velocity | Low against residential rotation (about 20 attempts per IP), useful against lazy bots | counters | this extension, via the counter-store SPI |
| New device / new location for this user | Low for stuffing (every attempt is "new"); high for account takeover | per-user history | separate extension |
| Impossible travel | Low for stuffing; medium for account takeover | per-user history | separate extension |
| New-login notification email | Account-takeover response, not bot defense | per-user history | separate extension |

Credential stuffing is one attempt per account from rotating residential IPs. Geo and ASN signals therefore cut off only part of the traffic; the CAPTCHA, verified before the password, stays the primary control. Network signals are most useful to decide **when** to demand a CAPTCHA or a step-up, rather than to block outright.

## Proposed shape in this extension

- **`ext-network-signal` SPI.** Takes the client IP and returns a `NetworkSignals` value object:
  - fields: country ISO code, continent, ASN number, AS organization, an `isHosting` flag, list-match tags;
  - implementations: `mmdb` (local MMDB reader for DB-IP, IPinfo, or MaxMind GeoIP2/GeoLite2 files) and `cidr-list` (operator file or realm attribute).
  - No network calls in the auth path. Lookups are in-memory, and a small per-node LRU cache is optional.
- **Database files.** The operator supplies the file path in SPI config, and we reload it when its modification time changes.
  - Keycloak never downloads anything in-process in v1. An init container, sidecar, or `geoipupdate` cron owns updates, which keeps license keys out of Keycloak and avoids each node downloading separately.
  - We document a reference setup for DB-IP Lite and IPinfo Lite.
- **Hosting-ASN classification.** We ship a small, documented ASN list of major cloud providers, which the operator can extend.
- **Risk condition.** `ext-condition-bot-risk` consumes the signals alongside the CAPTCHA verdict and score. Per-execution config sets which signals contribute and their thresholds, for example "hosting ASN or country not in list → require CAPTCHA / step up to OTP".
- **Failure policy.** A missing or unreadable database is a configuration error: it logs loudly and emits an event, and the conditions that depend on it evaluate according to a configurable policy (default: treat as risky, i.e. require CAPTCHA). An IP not found in the database counts as "unknown", not as an error.
- **Client IP.** Comes from Keycloak's connection after its `proxy-headers` and trusted-proxy configuration. We do not parse `X-Forwarded-For` ourselves, and the docs will say so.
- **Events.** Bot-protection events carry country and ASN. City, coordinates, and postal code are never recorded, and nothing geo-related goes into tokens.
- **Effort.** Roughly 3 to 4 days on top of the 18 to 22 in the brief. Sequence it after the CAPTCHA and direct-grant work.

## Data-source licensing

- **MaxMind GeoLite2.**
  - The EULA limits use to the licensee's internal business purposes. It requires attribution and requires replacing old database versions within 30 days of an update.
  - Disclosing the data to third parties, or including it in a product or service provided to customers, requires a paid commercial redistribution license.
  - For a hosted Keycloak service, assume GeoLite2 requires that license. A customer can use their own MaxMind account and file in their own deployment; Phase Two must not distribute GeoLite data in its images.
- **MaxMind GeoIP2 (paid).** Supported through operator-supplied files under the operator's own license.
- **DB-IP Lite.** Country, City, and ASN databases in MMDB format, updated monthly, licensed CC BY 4.0. Attribution with a link back to DB-IP is required. This is a good default.
- **IPinfo Lite.** Country and ASN in MMDB format (no city), free, licensed CC BY-SA 4.0, with commercial use allowed with attribution. Also a good default; we need country and ASN, not city.
- **Repo rule.** The repo ships no database files. Docs list the attribution text each source requires, for operators to place in their theme or legal notices.

## Separate extension for stateful signals (future)

If a customer needs new-device or new-location detection, impossible travel, or new-login notifications, build that as a separate extension. Its working name would be an account-takeover or login-risk extension, decided then. It would:

- reuse the `ext-network-signal` SPI from this extension through a small shared API artifact, or a copy, so it does not depend on this extension;
- store history with explicit retention, delete-on-user-delete, and coverage for data-subject access requests (DSARs);
- avoid writing on every login where possible, for example by storing a hashed, coarse device and location fingerprint and writing only on change;
- make privacy notice requirements part of its docs.

## Naming

`keycloak-bot-protection` and the package `io.phasetwo.keycloak.botprotection` still fit. Country, ASN, and IP-list signals are standard bot-mitigation inputs. The features that would make the name inaccurate (login history, device tracking, impossible travel) are deliberately out of scope here.

## Sources

- Keycloak-GeoAware docs: https://b2-code.github.io/Keycloak-GeoAware/
- Keycloak-GeoAware repository and releases: https://github.com/B2-Code/Keycloak-GeoAware
- MaxMind GeoLite EULA: https://www.maxmind.com/en/geolite2/eula
- MaxMind commercial GeoLite redistribution: https://www.maxmind.com/en/commercial-geolite-license
- DB-IP Lite: https://db-ip.com/db/lite.php
- IPinfo Lite: https://ipinfo.io/lite
