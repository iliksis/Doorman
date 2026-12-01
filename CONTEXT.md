# Doorman

Doorman is a small, invite-only identity provider that signs users in to the owner's own first-party Apps and tells each App which Roles the user holds in it.

## Language

**App**:
A first-party system that signs users in through Doorman and receives the user's identity and Roles for that App.
_Avoid_: Client (except for OAuth protocol terms such as client ID or public/confidential client), Application, relying party

**Session**:
A user's signed-in state at Doorman itself, which can be listed and revoked.
_Avoid_: Using a bare "session" for an App's own sign-in state (say App session)

**App session**:
An App's own record of one user's sign-in, holding the tokens Doorman issued to that App. It ends when Doorman rejects its refresh, not on a timer of its own.
_Avoid_: Session (on its own, which means a Doorman Session)

**Role**:
A named level of rights that an App defines in Doorman, such as `EDITOR`. Only the App gives it meaning.
_Avoid_: Permission, group

**Grant**:
A user's access to one App, together with exactly one Role in it. Without a Grant, there's no access.
_Avoid_: App access, assignment

**Admin**:
A user allowed to manage Doorman itself: users, Apps, Grants and Invites. This is unrelated to any App's Roles.
_Avoid_: Using "admin" for an App Role such as tthub `ADMIN`

**Reset link**:
A single-use link through which a user sets a new password. Only an Admin, or the CLI, can create one.
_Avoid_: Password reset token, recovery link

**App credential**:
A credential that an App issues and checks itself without Doorman, such as a calendar feed URL or an API token.
_Avoid_: Token (on its own, which means a Doorman-issued OAuth token)

**App SDK**:
A published package that an App installs to sign users in through Doorman and keep that sign-in alive by the App integration contract.
_Avoid_: Client package, client library
