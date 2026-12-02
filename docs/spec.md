# Doorman spec

The single valid specification for Doorman v1. It grew out of the original concept, with every decision from the [wayfinder map](https://github.com/iliksis/Doorman/issues/1) worked in. Terms come from [CONTEXT.md](../CONTEXT.md). How Apps integrate is in [app-integration.md](app-integration.md).

## 1. Stack

- **.NET 10, ASP.NET Core with Razor Pages** for the login, self-service and admin UI.
- **ASP.NET Core Identity** for users, password hashing (PBKDF2 by default) and lockout.
- **OpenIddict 7.10** as the OIDC server: authorization code flow with PKCE, plus refresh tokens. See [OpenIddict on .NET 10 with SQLite](https://github.com/iliksis/Doorman/issues/7).
- **EF Core with SQLite** (Microsoft.Data.Sqlite). OpenIddict's EF Core stores work on it unchanged.
- **Litestream v0.5.18** for continuous backup to Tigris.
- **Fly.io** with exactly one machine and one volume.

## 2. Data model

| Table | Purpose |
|---|---|
| `Users` (Identity) | Username, display name, password hash, security stamp, lockout, `IsAdmin`, deactivated |
| OpenIddict `Applications` | One per App: client ID, secret hash, redirect URIs, client type |
| `AppRoles` | The Roles of an App (`AppId`, `Name`). A Role name can't be changed. |
| `Grants` | User, App and **exactly one** Role. Unique per user and App. Having a Grant is having access. ([ADR 0002](adr/0002-one-role-per-user-and-app.md)) |
| `Invites` | Code hash, expiry, `UsedAt`, `UsedBy`, `CreatedBy`, `RevokedAt` |
| `InviteGrants` | One App and Role per entry, for the Grants an Invite carries |
| `UserSessions` | Session ID, user, created, last seen, IP, browser (user agent), `RevokedAt` |
| `AuditEvents` | Timestamp, event type, user, App, IP, details (JSON as text) |
| `DataProtectionKeys` | ASP.NET Core Data Protection key ring |
| OpenIddict `Authorizations`/`Tokens` | Each Authorization also records the Session ID it came from |

- **Timestamps:** every timestamp is a UTC `DateTime`. SQLite can't sort or filter `DateTimeOffset` on the server.
- **Time source:** Doorman's own code gets the time only through `TimeProvider`.

## 3. Sessions and tokens

Decided in [ADR 0001](adr/0001-sliding-sessions-that-bound-app-sign-ins.md) and [Session lifetime: absolute or sliding](https://github.com/iliksis/Doorman/issues/2).

- **Session lifetime:** a Session ends after **14 days of inactivity**, and after **30 days at most**. The cookie carries the Session ID, which is checked against `UserSessions` on every request. There's no "remember me" option and no special rule for Admins.
- **Last seen:** it's written only when the stored value is more than 5 minutes old.
- **Token lifetimes:** access and ID tokens last **10 minutes**, refresh tokens **14 days**.
- **On every code exchange and refresh** (in the token endpoint passthrough, one check in `AppAccess`):
  - the token must carry its Session, and that Session must not be revoked or expired;
  - the user must not be deactivated (`CanSignInAsync`);
  - a Grant must exist for `client_id`.

  If any check fails, the request returns `invalid_grant`. Otherwise the `roles` claim is rebuilt from the database and the Session's last-seen is updated.
- **Token claims:** `sub` (the Doorman user ID), `name`, and `roles` as an array that currently always holds exactly one element.
- **Ending the Session:** the end-session endpoint ends the Doorman Session. Apps then fail their next refresh within 10 minutes. There's no front-channel or back-channel logout.
- **Introspection and revocation:** revocation is enabled for every client, and introspection only for confidential clients.
- **Revoking:**
  - Sign out everywhere, a password change and revoking a Session mark the Sessions revoked.
  - Removing a Grant revokes that App's Authorizations and tokens straight away.
  - Deleting an App deletes its Grants, Roles and Invite Grants and revokes all of its tokens.
- **Keys:** two RSA certificates, one for signing and one for encryption, each a base64 PFX in a Fly secret, loaded with `X509CertificateLoader.LoadPkcs12`. To rotate: add the new certificate dated in the future, restart once that date passes, then remove the old one after 14 days. See [OpenIddict signing and encryption keys on Fly](https://github.com/iliksis/Doorman/issues/9).

## 4. Core flows

**Registration**
1. An Admin creates an Invite with one Role per App and gets a link to `/register?code=...`. The code is random, at least 128 bits, and stored only as a hash.
2. The user picks a username and a password of at least 12 characters, with no composition rules.
3. In one transaction, Doorman creates the user, copies the Invite Grants into `Grants` and marks the Invite as used.

**Signing in to an App**
1. The App redirects to `/connect/authorize`.
2. The user signs in, unless they already have a valid Session.
3. If there's no Grant for that App, the response is `access_denied`.
4. The App exchanges the code for tokens.

**Reset link** ([Account recovery with no email](https://github.com/iliksis/Doorman/issues/5))
- **Creating one:** an Admin creates a Reset link in the UI. It's shown once with a copy button, and the Admin sends it through their own channel.
- **Lifetime:** 24 hours, using Identity's reset token, which isn't stored anywhere.
- **Using it:** setting the password rotates the security stamp, so the link works once. It also revokes all of the user's Sessions and clears any lockout.
- **Forgotten passwords:** the login page says "Passwort vergessen? Wende dich an den Admin." There's no form for it.

**CLI** (run through `fly ssh console`, each recorded in the audit log)
- `dotnet Doorman.dll create-admin <username>`: creates a user with `IsAdmin` and prints a link for setting the password.
- `dotnet Doorman.dll reset-link <username>`: prints a Reset link for any user.
- `dotnet Doorman.dll import-users <app> <export.json> [--dry-run]`: see §9.

## 5. Admin UI

Only Admins (`IsAdmin`) have access. App Roles give no rights in Doorman.

- **Apps:** create one (the client secret is shown once), set redirect URIs, choose confidential or public client, create and delete Roles, and delete the App after a confirmation that shows how many users are affected.
  - A Role can be deleted only while no Grant or open Invite uses it.
  - Roles can't be renamed.
- **Users:**
  - list users, deactivate and reactivate them, and change `IsAdmin`;
  - give, change and remove Grants;
  - create a Reset link and revoke Sessions.

  The last Admin can't lose `IsAdmin` or be deactivated.
- **Invites:** create, list and revoke.
- **Audit log:** filter by user, App and event type.

## 6. Self-service

- Change password, which ends all of the user's other Sessions.
- View their own Sessions with IP, browser, created and last seen, and revoke them.
- See the Apps they hold a Grant for.

## 7. Audit log

Decided in [Audit events and retention](https://github.com/iliksis/Doorman/issues/10). Each feature records its own events.

| Area | Events |
|---|---|
| Sign-in | login succeeded, login failed, lockout, sign-out, Session revoked (one event per revoke that ended at least one Session, with the reason — sign-out, replaced at login, revoked by the user, password changed, password reset, deactivated, revoked by an Admin — who acted, and how many) |
| Tokens | first token issuance per App and Session, code exchange or refresh rejected (`code.rejected` / `refresh.rejected`, with the Session and the reason) |
| Account | password changed, Reset link created, reset completed, Invite created, redeemed or revoked |
| Admin | user deactivated or reactivated, `IsAdmin` changed, Grant added, changed or removed, App created, changed or deleted, client secret renewed, Role created or deleted |
| CLI | `create-admin`, `reset-link`, `import-users` |

- **Not logged:** successful refreshes.
- **Failed logins with an unknown username** are recorded as "unknown user", without the text that was typed.
- **IP:** every event stores the IP from `Fly-Client-IP`.
- **Who sees it:** only Admins.
- **Cleanup:** one `BackgroundService` runs every hour. It calls OpenIddict's `PruneAsync` for tokens and Authorizations, deletes audit events older than **90 days**, and deletes ended Sessions (revoked or expired).

## 8. Security baseline

Decided in [Rate limits and CSP](https://github.com/iliksis/Doorman/issues/11).

- **Lockout:** Identity locks a username for 15 minutes after 5 failures.
- **Rate limiting:** the ASP.NET Core rate limiter, keyed by IP, for POSTs only. It runs in memory, which is correct with one instance.

  | Endpoint | Limit |
  |---|---|
  | `/login` | 60 per 15 minutes |
  | `/register` and the Reset-link page | 10 per 15 minutes |
  | `/connect/token` | 600 per minute, sliding window |

  - **When a limit is hit:** HTTP 429 with `Retry-After`.
  - **The values are fixed:** the code carries a `shortcut:` comment saying they get retuned once real traffic is known.
- **Error messages:** login errors are always generic.
- **CSP:**

  ```
  default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self' <origins of all registered redirect URIs>
  ```

  - **`form-action`:** built from the App table and cached. Chrome also applies it to the redirect after the login POST.
  - **No inline scripts or styles.**
- **HSTS and other protections:**
  - **HSTS:** `max-age` of one year, without `includeSubDomains` and without preload.
  - **Antiforgery:** tokens on every form.
  - **Forwarded headers:** Fly terminates TLS, so the forwarded headers middleware is configured, and `Fly-Client-IP` is the client IP.

## 9. Migrating existing users

Decided in [Migrating the existing users of tthub and tt-db](https://github.com/iliksis/Doorman/issues/6).

- **Input:** each App supplies an export as JSON (local ID, username, display name, role). Doorman never reads an App's database.
- **What `import-users` does:**
  - creates users **without a password** and gives each a Grant matching their App role;
  - merges identical usernames across Apps into one user;
  - prints a Reset link for each imported user;
  - writes one mapping file per App (App user ID → `sub`).
- **Dry run:** `--dry-run` lists every merge and conflict without writing anything.
- **Repeating it:** running it again is safe.
- **Not imported:** users with an open invitation and deactivated members.

## 10. SQLite configuration

- **WAL mode:** set once at startup with `PRAGMA journal_mode=WAL`. EF Core also creates new databases in WAL mode.
- **Busy timeout:** a native busy timeout is optional, because Microsoft.Data.Sqlite already retries busy errors until `CommandTimeout`.
- **Foreign keys:** they stay switched on (the default).
- **Migrations:** applied at startup. Migrations must never drop Litestream's `_litestream_seq` and `_litestream_lock` tables.
- **Portability:** no raw SQL.

## 11. Fly.io

See [Litestream on Fly with Tigris](https://github.com/iliksis/Doorman/issues/8).

- **Volume:** one volume at `/data`, with the database at `/data/auth.db`. Exactly one machine, with auto-stop allowed. A short downtime on deploy and a cold start after idle are accepted.
- **Entrypoint:** `litestream replicate -exec "dotnet /app/Doorman.dll"`, with `restore-if-db-not-exists: true` in `litestream.yml`.
- **Tigris:** `endpoint` and `region: auto` are set explicitly in `litestream.yml`.
- **Shutdown:** `kill_timeout` is 30 seconds, so Litestream's final sync finishes.
- **Data Protection keys:** stored in SQLite, encrypted with the OIDC encryption certificate (`Oidc__EncryptionCertificate`). Keys created before this change stay plaintext until they expire (about 90 days); delete the `DataProtectionKeys` rows once at rollout to force re-encryption (this signs everyone out). Rotating that certificate needs the old one kept available until the key ring is re-encrypted; today only the current one is loaded, so rotating it signs everyone out.
- **Certificates:** come from Fly secrets (§3).
- **Deploys:** only after a green CI run.
- **Runbook:** `docs/operations.md` covers first setup, `create-admin`, key rotation and the restore test. The restore test runs once before go-live and after every Litestream upgrade: start a machine without a volume, restore, run `PRAGMA integrity_check`, and compare the user count.

## 12. Testing

Decided in [Testing strategy](https://github.com/iliksis/Doorman/issues/12).

- **Integration tests:** they use xUnit v3 with `WebApplicationFactory`, run against a temporary SQLite file per test class with the production migrations and PRAGMAs, and play the full OIDC flow over HTTP.
- **Unit tests:** only for pure logic.
- **Time:** tests use `FakeTimeProvider`. Where a library doesn't read the time through `TimeProvider`, the test moves the timestamps in the database.
- **Browser:** one Playwright (.NET) smoke test in Chromium: sign in, then land on the test App.
- **CLI:** integration tests for every CLI command.
- **CI:** GitHub Actions on every push and PR.

## Out of scope for v1

- Consent screens, dynamic client registration, external identity providers and multi-tenancy.
- Self-service password reset and self-registration without an Invite.
- MFA and passkeys.
- Horizontal scaling and Postgres.
- Delegated administration by App Admins.
- Implementing the integration in the Apps.
