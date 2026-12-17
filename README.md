# TeamAwearnessKit


## User Registration Interface

`User Registration Interface/app.py` lets people request a TAK Server account.

- New accounts land in the `pending-approval` group (set `REGISTRATION_GROUP`
  to change it). Give that group no access in TAK Server; approve a user by
  moving them into a real group in the admin UI.
- Settings go in `/etc/user-registration.env` (not in git):
  `REGISTRATION_TLS_CERT`, `REGISTRATION_TLS_KEY`, optionally
  `REGISTRATION_GROUP`, `REGISTRATION_PORT`, `REGISTRATION_BIND`.
- The service runs as the `tak` user with debug off.
