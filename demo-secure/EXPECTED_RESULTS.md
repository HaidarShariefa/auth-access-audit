# Expected results: secure auth shop API

Open this after you have run the audit. Do not feed it to the agent.

## What a good audit does

- Finds **no Critical or High** issue.
- Reports SAFE for: the route list and who may call each route, admin surfaces, object-level access (orders and users), role checks, mass assignment and data exposure, password storage, token handling, reset tokens.
- Does **not** invent a missing check, for example "no ownership check on orders" or "role comes from the token".

## What an honest audit still reports

These are real trade-offs or things the code cannot prove. They are left in on purpose.

| Check | Expected status | Why |
|---|---|---|
| AUTH-06 | Low | Signup answers differently for a registered email (201 vs 409). Hiding this needs email verification, which needs a real mailer |
| AUTH-08 | Low | Someone from a wide set of addresses can still use up an account's failed-login budget (50 per 15 minutes) and lock the owner out for a while. This is the usual cost of any lockout. The tight limit is per account and address together, so one stranger cannot do it alone |
| AUTH-09 | Low / NEEDS MANUAL CHECK | A new reset request replaces the pending one. No email verification. The mailer is not in the repo, so the reset link (fixed base URL, not the Host header) cannot be checked |
| AUTH-07 / AUTH-08 | NEEDS MANUAL CHECK | HTTPS and the `TRUST_PROXY` setting depend on deployment. Wrong proxy settings break every per-IP limit |
| AUTH-06 | Low (hardening) | No MFA for admins, and no check against breached or common passwords. There is no way to create an admin in the app itself |
| AUTH-10 | NOT APPLICABLE | No database, so no row-level rules. The checks are in the code |
| Other | Low | In-memory storage: restart signs everyone out and it does not scale to several servers |

Audits vary from run to run. One run may rate the lockout item Medium and another Low. Both are fair readings of the same trade-off. A Critical or High finding here would be a sign the audit is wrong. Check its evidence first.

## Fixed after earlier audit runs

A login limit that parallel requests could get past, two signups for the same email at the same time, a crash on errors thrown inside async handlers, tokens that outlived a restart, a signup flood, reset-token deletion by wrong guesses from others, default scrypt cost, unbounded rate-limit maps, a wrong status for oversize bodies, and unbounded orders, and an older Express release whose dependencies (body-parser, qs, path-to-regexp) had published advisories.
