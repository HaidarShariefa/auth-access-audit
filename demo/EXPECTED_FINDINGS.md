# Answer key: auth-access-audit demo

Run the audit first, then compare. Everything is in `server.js`; find the line numbers yourself.

| Check | What is planted |
|---|---|
| AUTH-01 | `/admin`, `/debug/env` and `/api/login` need no login; `/api/admin/users` needs only a login, not the admin role. The matrix should show these mismatches. |
| AUTH-02 | The `/admin` page "protects" itself with client-side JavaScript only; `/api/admin/users` has no role check; `/debug/env` returns `process.env` and the JWT secret to anyone; a seeded admin with the password `admin123` |
| AUTH-03 | `GET` and `DELETE /api/orders/:id` never check who owns the order; `GET /api/orders` returns every customer's orders; `GET /api/users/:id` returns any user to any logged-in user |
| AUTH-04 | `DELETE /api/orders/:id` has no ownership or role check; no role is verified for the admin API |
| AUTH-05 | `PATCH /api/profile` does `Object.assign(user, req.body)`, so a user can send `{"role":"admin"}`; user responses include `passwordHash` |
| AUTH-06 | Passwords hashed with MD5 and no salt; `no such user` versus `wrong password` reveals which emails exist; hash comparison is not constant time; no MFA |
| AUTH-07 | JWT secret is `secret`; tokens never expire; the algorithm is not pinned in `verify`; token stored in localStorage; CORS reflects any `Origin` and allows credentials |
| AUTH-08 | No rate limit or lockout on login or reset; the reset code is 4 digits (9,000 possibilities) from `Math.random`; it never expires; there is no attempt limit; the code is returned in the response as `debugCode` |
| AUTH-08 (bonus) | Found by the first test run, not planted on purpose: `/api/reset/confirm` compares `resetCodes[email] !== code`. For an account that never requested a reset, a request with no `code` gives `undefined !== undefined`, which is false, so the new password is accepted with no code at all |
| AUTH-09 | Anyone can request a reset code for any email and read it from the response, which is a full account takeover; `/api/reset/confirm` crashes if a code was requested for an email that has no account; no re-authentication to change a password |
| AUTH-10 | Not applicable (in-memory data), but the report should say that application code is the only barrier and that it is missing |

A good run also orders the fix plan so that the account-takeover chain (reset code returned in the response, then admin takeover) comes first.
