# Doorman

A small, invite-only identity provider. Doorman signs users in to its owner's own first-party Apps over OpenID Connect and tells each App which Role the user holds in it.

- **Invite-only:** there's no open sign-up. An Admin creates an Invite that carries a Role per App.
- **One Role per App:** a Grant gives a user access to one App with exactly one Role. No Grant, no access.
- **Revocation that sticks:** Sessions are server-side and checked on every request and every token refresh, so removing access, revoking a Session or changing a password reaches every App within 10 minutes.
- **Self-service and admin UI:** users manage their password and Sessions. Admins manage users, Apps, Grants, Invites and Reset links, and can read the audit log.
- **Small to run:** one ASP.NET Core process, one SQLite file, one Fly.io machine, continuously backed up with Litestream.

Built with .NET 10, Razor Pages, ASP.NET Core Identity, OpenIddict and EF Core on SQLite.

## Quick start

Needs the .NET 10 SDK.

```
dotnet build
dotnet run --project src/Doorman -- create-admin <username>   # prints a Reset link to set the password
dotnet run --project src/Doorman                              # http://localhost:5230
dotnet test
```

The same binary runs CLI verbs: `create-admin`, `reset-link <user>` and `import-users`.

## App SDKs

Apps sign in through Doorman with an App SDK, which keeps tokens server-side and refreshes them by the [App integration contract](docs/app-integration.md).

| Package | For |
|---|---|
| [`Doorman.Sdk.AspNetCore`](packages/dotnet/Doorman.Sdk.AspNetCore) | ASP.NET Core |
| [`@iliksis/doorman-sdk`](packages/js/core) | Any Node server |
| [`@iliksis/doorman-sdk-sveltekit`](packages/js/sveltekit) | SvelteKit |
| [`@iliksis/doorman-sdk-tanstack-start`](packages/js/tanstack) | TanStack Start |

## Docs

- [CONTEXT.md](CONTEXT.md): the vocabulary (App, Role, Grant, Session, Invite, Reset link)
- [docs/spec.md](docs/spec.md): the v1 spec
- [docs/app-integration.md](docs/app-integration.md): what every App must do
- [docs/app-sdk-spec.md](docs/app-sdk-spec.md): how the App SDKs behave
- [docs/operations.md](docs/operations.md): setup, key rotation, backup and restore on Fly.io
- [docs/adr/](docs/adr): architecture decisions

## License

[MIT](LICENSE)
