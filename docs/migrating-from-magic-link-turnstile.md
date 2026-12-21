# Migrating from the magic-link Turnstile steps

[keycloak-magic-link](https://github.com/p2-inc/keycloak-magic-link) includes Cloudflare Turnstile steps of its own. This guide maps them to keycloak-bot-protection and walks through moving a realm over without downtime.

The two extensions can be installed side by side: their provider ids do not overlap, and neither depends on the other. (**Magic Link with CAPTCHA** wraps magic-link's form when both are installed, looking it up at runtime; without magic-link it fails closed.) Move one flow at a time, and keep the old flow until the new one has run in production for a while; rolling back is binding the old flow again.

## What changes

| | magic-link Turnstile | keycloak-bot-protection |
|---|---|---|
| Vendors | Cloudflare Turnstile | Turnstile, reCAPTCHA v3, reCAPTCHA Enterprise, hCaptcha, ALTCHA |
| Keys | On each step's settings | Once per realm, through the [config API](../README.md#realm-configuration); sensitive keys can be vault references |
| Login theme | `cloudflare-turnstile` | Any theme that renders Keycloak's `scripts` list, including `keycloak.v2` and your existing FreeMarker themes |
| CSP | Add `https://challenges.cloudflare.com` to the realm's `frame-src` | Added automatically on protected pages only |
| Rollout | | Monitor mode records what would be blocked without blocking |
| Observability | | `bp_*` event details on every check, and Prometheus metrics |
| Not configured | The username-password step falls back to a plain login form | Every protected step blocks until a vendor is configured |

## Step mapping

| magic-link step (provider id) | keycloak-bot-protection step (provider id) |
|---|---|
| Cloudflare Turnstile validation (`ext-auth-cloudflare-turnstile`) | CAPTCHA Step (`ext-bp-captcha-step`); in front of Magic Link, Magic Link with CAPTCHA (`ext-bp-magic-link-form`) in place of both; in front of Choose User, Choose User with CAPTCHA (`ext-bp-reset-credentials-form`) in place of both |
| Cloudflare Turnstile Username Password Form (`ext-auth-turnstile-username-password`) | Username Password Form with CAPTCHA (`ext-bp-username-password-form`) |
| Cloudflare Turnstile validation, registration form action (`ext-turnstile-form-action`) | CAPTCHA (bot protection) (`ext-bp-registration`) |
| Condition - Turnstile Failed (`conditional-turnstile-failed`) | Condition - bot risk (`ext-condition-bot-risk`) |

There is also a username-first form, **Username Form with CAPTCHA** (`ext-bp-username-form`), and steps for paths the magic-link steps do not cover: the [email send throttle](../README.md#email-send-throttle) and the [password grant gates](../README.md#the-password-grant).

## Settings mapping

| magic-link setting | keycloak-bot-protection |
|---|---|
| Turnstile Site Key (`cloudflare_site_key`) | Realm config `site-key` |
| Turnstile Secret (`cloudflare_secret`) | Realm config `secret`, ideally as a vault reference such as `${vault.turnstile-secret}` |
| Action (`cloudflare_action`) | **Action** (`bp-action`) on each step. Each step has its own default (`login`, `username`, `reset`, `magic-link`, `verify`, `register`) and passes it to the widget, so nothing changes in Cloudflare. To keep reporting under your old action names, set them here. |
| Siteverify URL (`cloudflare_siteverify_url`) | Server option `KC_SPI_CAPTCHA_VERIFIER_TURNSTILE_SITEVERIFY_URL`, for testing only |
| Verify email on CAPTCHA failure (`verify_email_on_captcha_fail`) | No direct setting; see [Soft failures and step-up](#soft-failures-and-step-up) |
| Negate, on the condition | **Negate** (`bp-negate`) |

The Turnstile widget posts its token in the same field, `cf-turnstile-response`, in both extensions.

## Soft failures and step-up

The magic-link username-password step can let a login with a failed Turnstile check continue, mark it, and leave the decision to **Condition - Turnstile Failed** later in the flow (for example, to require a second factor), or to its **Verify email on CAPTCHA failure** setting.

keycloak-bot-protection expresses the same idea with monitor mode and **Condition - bot risk**:

- In `enforce` mode, a failed check stops the login on the form, before the password is checked.
- In `monitor` mode, a failed check continues as a **flagged** attempt. Vendor outages and low scores are flagged in both modes.
- **Condition - bot risk** with **Match flagged attempts** on (the default) matches flagged attempts, so a conditional sub-flow around it can ask for a second factor: OTP, WebAuthn, or magic-link's email OTP.

So the "CAPTCHA-gated 2FA" pattern becomes:

```
forms                                            ALTERNATIVE
├── Username Password Form with CAPTCHA          REQUIRED    (Mode: monitor)
└── second factor                                CONDITIONAL
    ├── Condition - bot risk                     REQUIRED
    └── OTP Form                                 REQUIRED
```

To require the second factor for every user who has one enrolled, as in the magic-link README's "2FA based on user settings" variant, set **Condition - bot risk** to **Disabled** and keep Keycloak's **Condition - user configured** in the sub-flow, exactly as before.

## Moving a realm

1. **Install** keycloak-bot-protection next to keycloak-magic-link.
2. **Configure the realm's vendor** with the same Turnstile site key and secret:

   ```sh
   curl -X PUT "https://auth.example.com/admin/realms/myrealm/bot-protection/config" \
     -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
     -d '{"vendor": "turnstile", "config": {"site-key": "0x4AAA...", "secret": "${vault.turnstile-secret}"}}'
   ```

   Tokens must have been solved on the hostname the request reaches Keycloak on. If users sign in under more than one hostname, list them all in `hostnames`.
3. **Copy each flow** that uses a magic-link Turnstile step (browser, registration, reset credentials, or a custom flow), and in the copy replace each step as in the [step mapping](#step-mapping). Set **Mode** to `monitor` on the new steps while you migrate.
4. **Switch the login theme** away from `cloudflare-turnstile` (to `keycloak.v2`, or to the theme you used before) at the same time as you bind the new flows. That theme renders its own Turnstile widget and token field, which would conflict with the widget this extension inserts. If you customized a copy of it, remove its Turnstile markup.
5. **Bind the new flows** as the realm defaults (**Action → Bind flow**). If a client had a flow override pointing at an old flow, point it at the new one, or better, remove the override; see [Binding flows](../README.md#binding-flows).
6. **Watch the events.** `LOGIN` and `LOGIN_ERROR` events now carry `bp_verdict`, `bp_reason` and `bp_would_block`. Look for real users with `bp_would_block=true`; `captcha_missing` usually means the widget did not render (theme or CSP), and `captcha_mismatch` a hostname or action mismatch.
7. **Enforce.** Set **Mode** to `enforce` on the steps where you want failed checks to stop the login. Keep `monitor` on steps that should only flag for the bot-risk condition.
8. **Clean up.** Delete the old flows once you no longer need to roll back. If you added `https://challenges.cloudflare.com` to the realm's `frame-src` only for the magic-link steps, you can remove it. Keycloak-magic-link itself stays installed if you use its other features.

## Behavior differences to expect

- **Missing configuration blocks.** If the realm has no vendor configured, or the vendor rejects the keys, every protected step blocks, in monitor mode too. Configure the realm (step 2) before binding the new flows.
- **Failed checks are not failed logins.** A blocked CAPTCHA re-renders the form without checking the password, and does not count toward brute-force lockout.
- **Errors are generic.** A failed check shows "Please complete the verification and try again." on every page, and on registration it hides the form's other errors, so a scripted request cannot learn whether a username or email is already taken.
- **Passkeys skip the CAPTCHA.** On servers whose login form offers passkeys, a passkey sign-in on Username Password Form with CAPTCHA does not need a CAPTCHA; there is no password to guess.
