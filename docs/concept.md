# Doorman: implementation concept (SQLite version)

Baseline concept for Doorman. Sections here count as decided unless a wayfinder ticket reopens them.

## 1. Stack

- **.NET 10, ASP.NET Core with Razor Pages** for the login, self-service and admin UI
- **ASP.NET Core Identity** for users, password hashing and lockout
- **OpenIddict** as the OIDC server, using authorization code flow with PKCE and refresh tokens
- **EF Core with SQLite** (Microsoft.Data.Sqlite)
- **Litestream** for continuous backup to S3-compatible storage (e.g. Tigris)
- **Fly.io** for hosting, with a single machine and one volume

## 2. Data model

| Table | Purpose |
|---|---|
| `Users` (Identity) | Username, password hash, security stamp, `IsAdmin` flag |
| `Applications` (OpenIddict) | Client ID, secret hash, redirect URIs, client type |
| `AppRoles` | Roles per app (`AppId`, `Name`) |
| `UserAppAccess` | Which user may use which app |
| `UserAppRoles` | Which roles a user has in an app |
| `Invites` | Code hash, expiry, `UsedAt`, `UsedBy`, `CreatedBy` |
| `InviteGrants` | The apps and roles an invite carries |
| `UserSessions` | Session ID, user, created, last seen, IP, user agent, `RevokedAt` |
| `AuditEvents` | Timestamp, event type, user, app, IP, details (JSON as text) |
| `DataProtectionKeys` | ASP.NET Core Data Protection key ring |
| OpenIddict tables | Authorizations and tokens, used for revocation |

All timestamps are stored as UTC `DateTime`, because SQLite can't order or compare `DateTimeOffset` in queries.

## 3. Core flows

**Registration**
1. The admin creates an invite in the UI, selecting apps and roles, and gets a link like `/register?code=...`.
2. The user picks a username and password.
3. In one transaction, the user is created, the grants are copied to `UserAppAccess` and `UserAppRoles`, and the invite is marked as used.

**Login to an app**
1. The app redirects to `/connect/authorize`.
2. The user logs in, unless they already have an auth-service session.
3. The service checks `UserAppAccess` for that client and returns `access_denied` if there is none.
4. The app exchanges the code for tokens containing `sub`, `name` and `roles`, with only that app's roles.

**Password reset**
1. The admin clicks "generate reset link", which uses Identity's reset token with a 1-hour lifetime.
2. The link is single-use, because changing the password rotates the security stamp.
3. Using it revokes all of the user's sessions and tokens.

## 4. Sessions, tokens and revocation

- **Auth-service cookie:** 24 hours absolute. It carries a session ID that is checked against `UserSessions` on each request.
- **Access and ID tokens:** 10 minutes.
- **Refresh token:** 24 hours.
- **Refresh:** access and roles are re-evaluated on every refresh, so role changes and removals propagate within 10 minutes.
- **Log out everywhere or access removed:** the service marks sessions as revoked and revokes the OpenIddict authorizations and tokens.
- **Immediate revocation:** apps that need it can call the introspection endpoint instead of trusting the token locally.

The catch is that a server-rendered app that creates its own long-lived cookie after login will bypass revocation. Client apps must tie their session to the token lifetime and refresh.

## 5. Admin UI

- **Users:** list, disable, edit app access and roles, generate a reset link, and revoke sessions.
- **Apps:** create one (the client secret is shown once), set redirect URIs, choose confidential or public client, and manage its roles.
- **Invites:** create, list and revoke.
- **Audit log:** filter by user, app and event type.

## 6. Self-service

- Change password, which revokes all other sessions.
- View and revoke active sessions.
- See the apps the user has access to.

## 7. Audit events

The log records: login success and failure, lockouts, logouts, token issuance per app, invite creation and redemption, password changes and resets, and all admin actions.

Token issuance is the most frequent write. Add a cleanup job (a hosted background service) that deletes old audit events and expired OpenIddict tokens, so the file stays small.

## 8. Security baseline

- **Lockout:** use Identity lockout, for example 5 failures for 15 minutes.
- **Rate limiting:** apply the ASP.NET Core rate limiter to `/login`, `/register` and `/connect/token`. In-memory state is correct here, since there is only one instance.
- **Hashing:** store invite codes hashed. Identity's default PBKDF2 password hashing is fine, and you can swap in Argon2id later through `IPasswordHasher`.
- **Passwords:** require a minimum of 12 characters with no composition rules.
- **Error messages:** keep login errors generic.
- **Web hardening:** use antiforgery tokens, CSP and HSTS.

## 9. SQLite configuration

- **WAL mode:** enable it once at startup with `PRAGMA journal_mode=WAL`. Reads then don't block writes, and Litestream requires it.
- **Busy timeout:** set about 5 seconds to avoid `SQLITE_BUSY` errors under concurrent writes.
- **Foreign keys:** Microsoft.Data.Sqlite enables them by default, so don't turn them off in the connection string.
- **Migrations:** EF Core rebuilds tables for many column changes. This works, but a few operations need manual migration code. Apply migrations at startup, which is safe with a single instance.
- **Portability:** avoid raw SQL, so a later move to Postgres is a provider swap plus regenerated migrations.

## 10. Fly.io specifics

- **Volume:** create one volume, mount it at `/data`, and point the connection string to `/data/auth.db`.
- **Machine count:** keep it at exactly 1. A volume attaches to one machine, so there is no horizontal scaling and each deploy causes a short downtime.
- **Auto-stop:** this works, since the volume persists while the machine is stopped. The first request after a stop takes a second or two longer.
- **Backups:** run Litestream in the container as the parent process of the app (`litestream replicate -exec`). Fly's daily volume snapshots are only a second line of defence.
- **Restore:** on start, restore from the replica if the database file is missing. Test this once before you have real users.
- **Data Protection keys:** persist them in SQLite through EF Core. Otherwise every deploy logs everyone out and breaks reset links.
- **OpenIddict keys:** load the signing and encryption certificates from Fly secrets. Don't use the development certificates.
- **Forwarded headers:** configure the forwarded headers middleware, since Fly terminates TLS. Use `Fly-Client-IP` for audit and rate limiting.
- **First admin:** bootstrap it from a Fly secret or a one-off CLI command on first start.

## 11. Build order

1. Identity on SQLite (WAL, busy timeout), login and logout, the session table, and admin bootstrap.
2. OpenIddict, with one test client working end to end.
3. Apps, roles and access checks at authorize and refresh.
4. Invites and registration.
5. The rest of the admin UI and the reset link.
6. Self-service, the audit log and the cleanup job.
7. Hardening.
8. Fly deployment: volume, secrets, Litestream, and a restore test.

## Assumptions to confirm

1. **Role definition:** roles are defined per app in the admin UI, not pushed by the apps through an API.
2. **Session length:** 24 hours is an absolute limit, not a sliding window that extends with activity.
3. **Revocation delay:** up to 10 minutes is acceptable for most apps.
4. **Admin rights:** "admin of the auth service" is a single global flag, separate from the per-app roles.
5. **Email:** no email addresses are stored at all.
6. **Availability:** a short downtime on each deploy and a cold-start delay after idle periods are acceptable.
