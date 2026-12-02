## Agent skills

### Issue tracker

Issues live in GitHub Issues (via the `gh` CLI); no remote is configured yet, so add one before using it. See `docs/agents/issue-tracker.md`.

### Triage labels

Default vocabulary: `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: one `CONTEXT.md` + `docs/adr/` at the repo root. See `docs/agents/domain.md`.

## Commands

.NET 10 SDK; tests use Microsoft.Testing.Platform (`global.json`).

```
dotnet build
dotnet run --project src/Doorman                      # http://localhost:5230, Development
dotnet test                                           # all tests
dotnet test --filter-method "*Refresh*"               # one test/class (MTP filter; also --filter-class)
dotnet ef migrations add <Name> --project src/Doorman # dotnet-ef is a local tool: `dotnet tool restore` first
```

`SdkEndToEndTests` also run each scenario against the JS core SDK in Node: build it first (`npm ci && npm run build` in `packages/js`), or those cases skip (they fail under `CI=true`).

Browser tests (`BrowserSmokeTests`) need Playwright: after a build run `pwsh tests/Doorman.Tests/bin/<Config>/net10.0/playwright.ps1 install chromium` (CI does this, then `dotnet test --no-build`).

CLI verbs go through the same binary: `dotnet run --project src/Doorman -- create-admin <user>` (also `reset-link <user>`, `import-users`). Any first arg not starting with `-` is a CLI command (`Program.cs` → `Cli.cs`); the web host never starts.

## Architecture

Single ASP.NET Core Razor Pages project (`src/Doorman`) that is both the login/admin UI and an OpenIddict OIDC server, backed by one SQLite file (`Database:Path`, default `auth.db`) with EF Core. `Program.cs` migrates the DB on startup and switches to WAL; it throws if the DB directory is missing (unmounted Fly volume) rather than creating it.

- `Identity/` holds the domain services (invites, grants, sessions, reset links, user admin, prune) plus the DI setup extensions (`AddDoormanAuth`, `AddDoormanHardening`, `AddDoormanOidc`, `AddDoormanKeyRing`). OIDC signing/encryption certs and the Data Protection key ring come from config (`Oidc__SigningCertificate`, `Oidc__EncryptionCertificate`, base64 PFX).
- `Audit/AuditWriter` records every security-relevant action; new admin/auth flows should write an audit event.
- Sessions are server-side rows (`UserSessions`) checked on every request and on every token refresh; Grants (one Role per user+App) drive the `roles` claim. See `docs/spec.md` §2–3 and the ADRs before changing session, token or Grant behaviour.
- All time goes through `TimeProvider`; all timestamps are UTC `DateTime` (SQLite can't query `DateTimeOffset`).
- Deployment is exactly one Fly.io machine + volume with Litestream backup to Tigris (`fly.toml`, `litestream.yml`, `docs/operations.md`). CI is three path-filtered workflows (`ci.yml` server tests, `sdk-dotnet.yml`, `sdk-js.yml`) on PRs and `main`; `deploy.yml` deploys after `CI` succeeds on `main`, whose push filter lists only deploy inputs — keep it in step with what the `Dockerfile` copies.

Tests (`tests/Doorman.Tests`) are integration tests: `DoormanFactory` boots the real app against a temp SQLite file with a `FakeTimeProvider` and generated certs, and strips hosted services (the prune job). Use one factory per test class. Shared plumbing lives there too (`NewClient`, `AddUserAsync`, `SignedInClientAsync`, `Db`), and `FormPosting` posts Razor forms with the antiforgery token (`PostFormAsync`, `LoginAsync`, `LoginAtAsync`); use them instead of re-declaring helpers.

## Docs

`docs/spec.md` is the single valid v1 spec; `docs/app-integration.md` is the contract for Apps; `CONTEXT.md` defines the vocabulary (App, Role, Grant, Admin, Session, Invite, Reset link) — use those terms, not "client"/"permission"/"group".
