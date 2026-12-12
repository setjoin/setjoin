# Guest invitation acceptance (#342)

Run `guest_invite_oracle::` in `setjoin-auth` target `suite_auth_catalog`. GET, HEAD and POST use fresh PostgreSQL fixtures and loopback listeners. The auth and public gateway mounts run independently. Public cases include browser origins, guest bearer credentials and forwarded addresses.

Tests verify the localized disclosure, exact invitation and password outcomes, creation of history, activation and terminal times, `guest.invite_accept` audit, request attempts and `session_revoke` notifications. A second guest remains unchanged. Repeated requests, rate limits and rollback cases check state at each step.

Additional tests cover the terminal delay, lock release, concurrent disclosure and acceptance, executor deadlines, shared threat settings and CAPTCHA responses. Upgrade cases exercise missing reducers and worker privileges. Common passwords and password history refuse acceptance without changing credentials (#347).
