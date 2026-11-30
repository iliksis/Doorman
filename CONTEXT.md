# Doorman

Doorman is a small, invite-only identity provider that signs users in to the owner's own first-party Apps and tells each App which Roles the user holds in it.

## Language

**App**:
A first-party system that signs users in through Doorman and receives the user's identity and Roles for that App.
_Avoid_: Client (except for OAuth protocol terms such as client ID or public/confidential client), Application, relying party

**Session**:
A user's signed-in state at Doorman itself, which can be listed and revoked.
_Avoid_: Using "session" for an App's own sign-in state
