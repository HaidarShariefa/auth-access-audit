# Auth shop API (secure version)

The same fake shop API as [../demo](../demo), with the bugs fixed: every route is denied by default, ownership is checked inside each lookup, the server sets prices and roles, passwords use scrypt with a safe cost, tokens are short-lived and revocable, and login, signup and reset are rate limited. Tests run with `JWT_SECRET=<32+ random characters> node --test` after `npm ci`.

Same idea as the vulnerable demo, but fixed. Use it to check the audit prompt. A good audit should report mostly SAFE here and should **not invent problems**. It will still list a few honest Low items and "needs manual check" items, because some things cannot be seen from the code. See EXPECTED_RESULTS.md after you have run the audit.

Fake data only. Do not deploy this as it is.
