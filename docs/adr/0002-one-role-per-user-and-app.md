# One Role per user and App, held in a single Grant

The concept kept App access (`UserAppAccess`) and Roles (`UserAppRoles`) apart and allowed any number of Roles per App. Instead, a user has at most one **Grant** per App: one row holding user, App and exactly one Role. Having a Grant *is* having access. Both first Apps (tthub with `USER < EDITOR < ADMIN`, tt-db with `member < admin`) already model exactly one Role per user. Merging the tables removes the "access but no Role" case and one table. Invites carry one Grant per App the same way.

## Consequences

- Tokens still carry a `roles` claim as an array, which currently always holds exactly one element. Apps read the standard format, and moving to several Roles later doesn't change the token contract.
- Doorman stores Role names only, with no order. Each App decides what a Role may do and denies access when it sees a Role name it doesn't know.
- Role names can't be renamed, because that would silently change the token value. A Role can be deleted only while no Grant or open Invite uses it.
- Doorman's own admin rights are a global `IsAdmin` flag on the user, not a Role. Doorman isn't registered as one of its own Apps. App Roles such as tthub `ADMIN` give no rights in Doorman, and only Doorman admins manage users, Grants and Invites.
