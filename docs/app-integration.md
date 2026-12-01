# App integration contract

What every App must do so that a revocation at Doorman takes effect. Decided in [Rules every App must follow](https://github.com/iliksis/Doorman/issues/3); builds on [ADR 0001](adr/0001-sliding-sessions-that-bound-app-sign-ins.md).

## Client registration

- A server-rendered App is a **confidential client**: client secret plus PKCE, authorization code flow.
- Public clients (SPA, mobile) stay possible later, but none exists yet.

## Keeping an App sign-in

1. After the code exchange, the App keeps the access, refresh and ID tokens **server-side** in its own App session. The ID token is kept because sign-out needs it.
2. On a request where the access token is older than its 10-minute lifetime, the App refreshes first. Doorman rotates refresh tokens, so concurrent requests on one App session must share a single refresh.
3. If Doorman **rejects** the refresh (`invalid_grant`), the App deletes its App session and sends the user to Doorman to sign in again.
4. If the refresh **cannot be completed** (network error, 5xx), the App keeps its App session, refuses that request with a 503 and tries again on the next one. It never serves a request on a stale access token.
5. The App's cookie must never outlive the Doorman Session. In practice, the App session ends when Doorman rejects a refresh, not on its own timer.

The [App SDKs](app-sdk-spec.md) implement these steps.

A revocation at Doorman (access removed, Session revoked, password changed, sign out everywhere) therefore reaches every App **within 10 minutes**. That's accepted for tthub and tt-db; neither needs introspection.

## Identity and Roles

- An App keeps its own user row, keyed by Doorman's `sub`.
- On every sign-in and every refresh, the App overwrites that row's name and Roles from the token. Roles are maintained only in Doorman.
- Apps store no passwords. Their own sign-in, invitation and password-reset flows go away.

## Sign-out

- Signing out of an App deletes its App session and redirects to Doorman's end-session endpoint with the ID token as `id_token_hint`, which ends the **Doorman Session**. Doorman ignores a request without a valid hint.
- The other Apps then fail their next refresh and sign the user out within 10 minutes. There's no front-channel or back-channel logout.

## App credentials (known gap)

App credentials, such as tthub's calendar feed URL and tt-db's API tokens, are issued and checked by the App itself. Doorman doesn't know about them.

- **The gap:** removing a user's access in Doorman does **not** disable their App credentials.
- **The procedure:** when removing a user's access, the admin also revokes their App credentials in the App.
- **If that's not enough:** the next step would be a Doorman endpoint that an App calls with client credentials to ask whether a user still has access.
