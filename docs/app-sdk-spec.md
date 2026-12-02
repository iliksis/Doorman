# App SDK spec

How the App SDKs are built. Charted in [Map: App SDKs for Doorman sign-in](https://github.com/iliksis/Doorman/issues/46); every decision below links to the ticket that made it. The behaviour they implement is the [App integration contract](app-integration.md). Vocabulary is in [CONTEXT.md](../CONTEXT.md).

## Packages

| Package | Registry | For | Depends on |
| --- | --- | --- | --- |
| `@iliksis/doorman-sdk` (core) | npm | any JS server | `openid-client` v6 |
| `@iliksis/doorman-sdk-sveltekit` | npm | tt-db | core |
| `@iliksis/doorman-sdk-tanstack-start` | npm | tthub | core |
| `Doorman.Sdk.AspNetCore` | NuGet | workboard's API (BFF) | `Microsoft.AspNetCore.Authentication.OpenIdConnect` |

Not built: native clients (workboard MAUI and CLI), UI of any kind, any dependency on Duende, better-auth or an ORM.

## What every SDK does

Each SDK is a full session manager for **confidential-client** Apps. It implements the contract steps and nothing else. An App wires in three things: configuration, a **store**, and a **user hook**.

### Configuration

| Setting | Meaning |
| --- | --- |
| `issuer` | Doorman's base URL. Endpoints come from its discovery document. JS accepts plain `http` only for a loopback issuer (`localhost`, `127.0.0.1`, `[::1]`). |
| `clientId`, `clientSecret` | The App's registration in Doorman (confidential, authorization code + PKCE). |
| `redirectUri` | Absolute URL of the callback route. Must be registered in Doorman. |
| `postLogoutRedirectUri` | Optional. Must be registered in Doorman. |
| `store` | See below. |
| `onUser` | See below. |
| `deniedPath` | Where the browser goes when Doorman reports no Grant. Default `/auth/denied`. The App renders it. |
| `routes` | Default `/auth/login`, `/auth/callback`, `/auth/logout`. |
| `cookieName`, `secureCookies` | Default `doorman_session`, `true`. |
| `fetch`, `now` | JS only: test seams, see [Tests](#tests). .NET uses `HttpClient` through the factory and `TimeProvider`. |

Scopes are fixed: `openid profile offline_access`.

### The store

The App implements three operations on opaque strings. The SDK serialises its own records; the App never sees their shape. ([API ticket](https://github.com/iliksis/Doorman/issues/50), [BFF ticket](https://github.com/iliksis/Doorman/issues/54))

```ts
interface SessionStore {
  get(key: string): Promise<string | undefined>;
  put(key: string, value: string, expiresAt: Date): Promise<void>; // insert or overwrite
  delete(key: string): Promise<void>;
}
```

The .NET interface is the same three operations, async, with `DateTimeOffset`.

- Keys are the SHA-256 (base64url) of the random value in the cookie or of the `state` parameter, never the value itself, so a leaked database cannot be replayed.
- `expiresAt` is a garbage bound, not a session timer: an App session gets 14 days (Doorman's refresh token lifetime) from its last successful refresh. A pending sign-in gets 10 minutes. The App deletes rows past `expiresAt`, lazily or in a sweep.
- Core ships an in-memory store for tests only.
- Two record kinds live in the store: a **pending sign-in** (`state`, PKCE verifier, nonce, `returnTo`) and an **App session** (access, refresh and ID tokens, the access token's issue time and `expires_in`, the local user id).

### The user hook

```ts
onUser(user: { sub: string; name: string; roles: string[] }): Promise<{ id: string | number }>
```

- Called after a successful sign-in and after every successful refresh. The App upserts its own user row and returns the local id; the SDK stores that id in the App session and exposes it on every request. ([tt-db ticket](https://github.com/iliksis/Doorman/issues/49))
- The App owns its user table, its key, and how an existing user is linked to a `sub`.
- `roles` is always an array (ADR 0002 gives exactly one today, but the array is the contract).
- Called only when the token response contains an ID token. If a refresh response has none, the hook is skipped and the stored name and Roles stay.
- If the hook throws, the request fails with a 500. The new tokens are saved **before** the hook runs, because rotation has already invalidated the old refresh token.

### Sign-in

1. `login`: create `state`, a PKCE verifier and a nonce; store the pending sign-in; redirect to Doorman's authorize endpoint. `returnTo` is accepted only as a relative path starting with a single `/`, with no backslash or control character anywhere (browsers drop tabs and newlines, which would turn `/<TAB>/host` into `//host`); anything else becomes `/`. The response also sets a 10-minute `<cookieName>_login` cookie (`HttpOnly`, `Secure`, `SameSite=Lax`) holding a random value; the pending record stores its hash. This binds the sign-in to the browser that started it, so a callback link sent to someone else cannot sign them in as the attacker (login CSRF). The .NET package gets the same protection from the OIDC handler's correlation cookie.
2. `callback`:
   - A callback without the matching login cookie returns **failed**.
   - `error=access_denied` returns the typed result **denied**; the route redirects (303) to `deniedPath`. Any other `error` returns **failed**; the route responds 400 with no body detail.
   - Otherwise exchange the code with the stored verifier, sending the **configured** `redirectUri` as `redirect_uri` (never the URL the App saw, which a proxy can change), check `state`, the ID token's issuer, audience, expiry and nonce, call `onUser`, save the App session, set the cookie (`HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, value 256 random bits), clear the login cookie and redirect (303) to `returnTo`. The pending record is deleted on first use.
   - The session cookie is a **fixed bound of 14 days from sign-in** and is not re-issued. The stored App session slides (14 days from each refresh), so the cookie can only end a session earlier than Doorman would, never later; an active user re-signs in through Doorman at most every 14 days, usually without a prompt. The .NET cookie is a browser-session cookie, so closing the browser also ends it.

### Resolving a request

`resolveSession(request)` returns one of:

| Result | When | The route layer does |
| --- | --- | --- |
| `ok` `{ sub, name, roles, localUserId }` | Cookie maps to a stored App session whose access token is still valid, or was just refreshed. | Passes the identity to the App. |
| `anonymous` | No cookie, no stored App session, or Doorman rejected the refresh. A rejected refresh also deletes the App session. | Lets the App decide (usually redirect to login). The cookie is cleared. |
| `unavailable` | The refresh could not be completed. | Responds 503. The App session is kept. |

Refresh rules ([API ticket](https://github.com/iliksis/Doorman/issues/50)):

- Refresh when `now >= issuedAt + expires_in`, before serving the request. Never serve a request on an expired access token.
- Only a definitive `invalid_grant` ends the App session. Network errors, timeouts, 5xx and `invalid_client` (a misconfigured secret, which must log loudly) are `unavailable`: one bad deploy must not sign everyone out.
- **Single flight:** concurrent requests on one App session share one refresh, keyed by the store key, held in process. This assumes **one running instance per App**; tt-db and tthub mount a Fly volume, which implies it. For more instances the upgrade is a store-level lock (not built).
- The refresh response replaces access, refresh and ID tokens and the issue time, and resets `expiresAt`.

### Sign-out

`logout` accepts **POST only**. It deletes the App session, clears the cookie and redirects (303) to Doorman's end-session endpoint with `id_token_hint` and, if configured, `post_logout_redirect_uri`. With no App session it redirects to `postLogoutRedirectUri` or `/`. The .NET package returns the URL as JSON instead, see below.

### Security rules for every SDK

- Tokens never appear in logs, errors or responses.
- A response to the browser never contains a token, only the opaque session cookie.
- The client secret is read once at configuration; it is not exposed to the user hook.
- Redirect targets after sign-in are relative paths only.

## `@iliksis/doorman-sdk` (core)

Framework-agnostic and built on Web-standard `Request` and `Response`. Protocol work (discovery, PKCE, code and refresh grants, end-session URL, ID token claims) is delegated to `openid-client` v6; the SDK writes everything else in this document. ([OIDC research](https://github.com/iliksis/Doorman/issues/48))

```ts
const sdk = createDoormanSdk(config);

sdk.login(request): Promise<Response>
sdk.callback(request): Promise<{ kind: 'signed-in'; response: Response } | { kind: 'denied' } | { kind: 'failed' }>
sdk.logout(request): Promise<Response>
sdk.resolveSession(request): Promise<{ status: 'ok'; user: SessionUser } | { status: 'anonymous'; clearCookie?: string } | { status: 'unavailable' }>
sdk.handle(request): Promise<Response | null>
sdk.isAuthRoute(request): boolean
```

- `handle` owns the auth routes (paths from `routes`, a trailing slash ignored): `GET` login and callback, `POST` logout, `405` otherwise. A denied callback redirects to `deniedPath`, a failed one answers `400`. Any other path returns `null`, and the adapter goes on.
- `clearCookie` is set only when the request carried the session cookie (exact name), so adapters append it as is.

The adapters only bridge their framework's request and locals. Core is `ESM` with `.d.ts`, built with `tsc` alone.

## `@iliksis/doorman-sdk-sveltekit` (tt-db)

- `doormanHandle(sdk): Handle`, composed with `sequence()`:
  - serves the auth routes through `sdk.handle`, and a `GET` on the denied path is left to the App;
  - on every other request calls `resolveSession`; `unavailable` raises `error(503)`;
  - sets `event.locals.doorman = { sub, name, roles, localUserId } | null` (`App.Locals` typing shipped).
- The App decides what to protect, for example redirecting `locals.doorman === null` to `/auth/login?returnTo=…`.
- tt-db keeps its `/healthz`, `/mcp` and `/login`-style public paths in its own handle, as today.

## `@iliksis/doorman-sdk-tanstack-start` (tthub)

- `doormanAuthHandler(sdk)` is the GET and POST handler for a catch-all server route `/auth/$`; it answers `404` for any path `sdk.handle` does not serve.
- `doormanMiddleware(sdk)` is a request middleware that runs `resolveSession` and adds `context.doorman` (same shape as above, or `null`); `unavailable` returns 503.
- **To confirm at build time:** the exact `createMiddleware` and server-route API names in the installed `@tanstack/react-start` (1.168 at charting). The behaviour above is the spec; the names are not.

## `Doorman.Sdk.AspNetCore` (workboard's API as a BFF)

([BFF ticket](https://github.com/iliksis/Doorman/issues/54), [sign-in model ticket](https://github.com/iliksis/Doorman/issues/55)) workboard's API is the single confidential client. Browser frontends (React, Angular, Vue, Svelte, Blazor) get a same-site cookie and hold no tokens and no OIDC code.

```csharp
builder.Services.AddDoormanSdk(o => {
    o.Issuer = ...; o.ClientId = ...; o.ClientSecret = ...;
    o.SessionStore = new SqliteSessionStore(...);   // App implements IAppSessionStore
    o.OnUser = async user => await users.UpsertAsync(user); // returns the local id as string
});
app.UseDoormanSdk();      // after UseRouting, before UseAuthorization
app.MapDoormanSdk();      // /auth/login, /auth/callback, /auth/user, POST /auth/logout
```

- **Store:** the package implements `ITicketStore` on the cookie handler and serialises the `AuthenticationTicket` itself, so `IAppSessionStore` is the same three string operations as in JS. The cookie holds only the opaque key. `SaveTokens` in the cookie is never used.
- **Refresh:** written directly (no Duende): one refresh-token POST to Doorman's token endpoint, run from the cookie's `OnValidatePrincipal` on each request, with the same rules as above (`invalid_grant` rejects the principal and deletes the App session; anything else returns 503; single flight per key). The cookie handler's sliding expiration is **off**: it would re-save the ticket as loaded and undo the rotated tokens after about 7 days. The refresher extends the ticket itself to 14 days from each refresh.
- **Handler paths:** the OIDC handler's remote sign-out path (`/signout-oidc`) is disabled, since a plain GET to it would end the App session and Doorman has no front-channel logout. The `/auth/*` endpoints allow anonymous callers, so a host fallback policy requiring a signed-in user cannot block sign-in.
- **Hosting:** frontends and API share one origin: the API serves the built frontends, or a reverse proxy fronts both. The package does not prescribe which. The cookie is `SameSite=Lax`; there is no CORS. In development the SPA dev server proxies `/api` and `/auth` to the API, and the `localhost` redirect URI is registered in Doorman.
- **CSRF:** `SameSite=Lax` plus middleware that rejects any non-`GET`/`HEAD`/`OPTIONS` request to a cookie-authenticated route unless it carries `X-Requested-With`. No antiforgery tokens.
- **Frontend contract** (the only thing a frontend relies on):

| Route | Behaviour |
| --- | --- |
| `GET /auth/login?returnUrl=` | Starts sign-in (browser navigation). |
| `GET /auth/callback` | Doorman's redirect target. Ends at `returnUrl`, or at `deniedPath` for no Grant. |
| `GET /auth/user` | `200 { sub, name, roles }` with a session, otherwise `401`. |
| `POST /auth/logout` | Needs `X-Requested-With`. Responds `200 { "redirect": "<end-session URL>" }`; the frontend navigates there. |

  API routes return `401` for no session, never a redirect, and `503` when Doorman is unreachable.

## Tests

([test strategy ticket](https://github.com/iliksis/Doorman/issues/52))

- Every SDK has unit tests against a **fake token endpoint**. JS takes `fetch` and `now` in its config as test seams; .NET uses `HttpClient` through the factory and `TimeProvider`. No mocking library.
- The suites cover the same checklist, identical across packages where applicable:
  1. code exchange with PKCE, and a `state` mismatch rejected
  2. refresh only once the access token has expired
  3. refresh overwrites name and Roles through the user hook
  4. `invalid_grant` deletes the App session
  5. a transport error or 5xx returns 503 and keeps the App session
  6. concurrent requests trigger exactly one refresh
  7. sign-out sends `id_token_hint`
  8. no Grant gives the typed denied result
  9. (.NET) missing CSRF header rejected; `401`, not a redirect
  10. the new tokens are saved even when the user hook throws
- **Conformance against a real Doorman (`SdkEndToEndTests`):** one suite of the contract's scenarios (sign-in with PKCE and the Role, refresh showing a changed Role, revoked Session, removed Grant, sign-out ending the Doorman Session), run once per SDK. Doorman runs in-process over Kestrel (`DoormanFactory.UseKestrel(0)`). A small driver per SDK hides the route differences: the .NET App is hosted in-process, the JS App is `tests/Doorman.Tests/sdk-js-app/app.mjs` (JS core on `node:http`) in a Node process, configured and clocked through test-only endpoints. The JS cases need `npm ci && npm run build` in `packages/js`; without it they skip locally and fail under CI.
- Already proven in Doorman's own tests: a refresh returns a fresh ID token carrying the current Roles.
- CI: a new Node job in `ci.yml` (`setup-node`, `npm ci`, `tsc` build, `vitest`, working in `packages/js`).

## Layout, versioning, release

([packaging ticket](https://github.com/iliksis/Doorman/issues/51), [read-access ticket](https://github.com/iliksis/Doorman/issues/53))

- `packages/js/{core,sveltekit,tanstack-start}` is its own npm workspace with its own `package.json`; the repo root stays .NET-only. `packages/dotnet/Doorman.Sdk.AspNetCore` joins `Doorman.slnx`. The Doorman server never references the SDK.
- One **lockstep version** for all four packages, tagged `sdk-vX.Y.Z`, bumped by hand. The first release was `0.0.1`; stay `0.x` until tt-db has adopted the SDK. Compatibility with Doorman is stated by contract revision in this repo's docs, since Doorman itself has no versions.
- A new workflow on tags `sdk-v*`, separate from `deploy.yml`: build, test (including the Node job), publish npm and NuGet with the built-in `GITHUB_TOKEN` (`packages: write`). Accepted cost: an SDK-only merge to `main` still redeploys Doorman.
- npm needs `repository` and `publishConfig.registry`; NuGet needs `<RepositoryUrl>`, so the package links to this repo.
- Compiled ESM with `.d.ts`; no bundler, no CommonJS.

### Visibility

The packages are **public**, and making a package public cannot be undone. GitHub says a package starts private on first publish, but after the first release (`sdk-v0.0.1`) all four showed "This package is currently public" in their package settings without anyone changing them. Check a package's settings after each new package is first published instead of assuming either way.

### Consuming

**Public does not mean anonymous.** Tested against the registries with the four published packages (0.0.1): `npm view` without a token answers `401 authentication token not provided`, and with an invalid token `401 User cannot be authenticated`. NuGet's index answers 401 without credentials but 200 with any credentials. So every consumer needs a real token for npm, and credentials configured for NuGet, exactly as below.

- **Local dev:** one classic PAT with only `read:packages`, one-year expiry, kept in the password manager and in the user-level `~/.npmrc` and NuGet credential store. Each consumer commits a project `.npmrc` with only `@iliksis:registry=https://npm.pkg.github.com`.
- **GitHub Actions:** the built-in `GITHUB_TOKEN` with `permissions: packages: read`.
- **Docker builds on Fly (tt-db, tthub):** pass `GITHUB_TOKEN` as a build secret (`flyctl deploy --build-secret`) and read it with `RUN --mount=type=secret`, so it never lands in an image layer. tt-db's Dockerfile copies `.npmrc`, which must stay token-free. `flyctl deploy` has the `--build-secret` flag (checked in its help); a real build with it has not been run yet.

## What each App's adoption requires

Not part of this effort, but the SDKs must make it possible.

- **All Apps:** register the App in Doorman as a confidential client with its callback and post-logout URIs; define its Roles; create Grants for every user.
- **tt-db:** remove better-auth and the password, invite, reset and `create-admin` flows; add a nullable unique `doorman_sub` column to `member`, link existing members to their `sub`, then upsert by `sub` in the hook; map the `admin`/`member` roles from Doorman's Role; keep the `/mcp` bearer token (an App credential, unaffected); note the lost `deactivated_at` login block (a removed Grant replaces it).
- **tthub:** same shape; the calendar feed URL stays (App credential). Revoking a removed user's App credentials stays a manual step.
- **workboard:** has no auth today. Add the BFF package and serve frontends and API from one origin.
