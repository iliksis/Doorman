# Sliding Sessions that bound App sign-ins

A Doorman Session slides instead of ending 24 hours after sign-in, as `docs/concept.md` §4 proposed. It ends after 14 days of inactivity and after 30 days at most. Both Apps are used on phones, and a daily password prompt there is real friction. A longer lifetime costs no revocation power, because every request checks the Session against `UserSessions` anyway.

Every App sign-in is tied to the Session it came from. Each OpenIddict authorization records the Session ID, and a refresh fails once that Session is revoked or expired. A successful refresh counts as Session activity, so an App's sign-in never outlives the Doorman Session and active App users are not signed out. "Sign out everywhere", password changes and Session revocation therefore end App sign-ins within one access-token lifetime (10 minutes).

## Consequences

- The refresh-token lifetime is set to the 14-day inactivity window. The Session, not the refresh token, is the real limit.
- Last-seen is written only when the stored value is more than 5 minutes old, to keep SQLite writes rare.
- There is no "remember me" option and no shorter Session for admins: one rule for everyone.
