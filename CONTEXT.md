# Doorman

Doorman is a small, invite-only identity provider that signs users in to the owner's own first-party Apps and tells each App which Roles the user holds in it.

## Language

**App**:
A first-party system that signs users in through Doorman and receives the user's identity and Roles for that App.
_Avoid_: Client (except for OAuth protocol terms such as client ID or public/confidential client), Application, relying party

**Session**:
A user's signed-in state at Doorman itself, which can be listed and revoked.
_Avoid_: Using "session" for an App's own sign-in state

**App credential**:
A credential that an App issues and checks itself without Doorman, such as a calendar feed URL or an API token.
_Avoid_: Token (on its own, which means a Doorman-issued OAuth token)
