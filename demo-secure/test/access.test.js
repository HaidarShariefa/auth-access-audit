const test = require("node:test");
const assert = require("node:assert");

process.env.JWT_SECRET = "test-secret-test-secret-test-secret-1234";
const { app, setMailer, _users, _clearLimits } = require("../server.js");

let server;
let base;
test.before(() => {
  server = app.listen(0);
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(() => server.close());

async function call(method, path, { body, token } = {}) {
  const res = await fetch(base + path, {
    method,
    headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  let json = null;
  try { json = await res.json(); } catch {}
  return { status: res.status, json };
}

async function register(email, password = "correct-horse-battery") {
  await call("POST", "/api/signup", { body: { email, password, displayName: email.split("@")[0] } });
  const { json } = await call("POST", "/api/login", { body: { email, password } });
  return json.token;
}

test("every protected route rejects anonymous callers", async () => {
  for (const [method, path] of [["GET", "/api/orders"], ["GET", "/api/orders/1"], ["GET", "/api/users/1"], ["GET", "/api/admin/users"], ["PATCH", "/api/profile"]]) {
    assert.strictEqual((await call(method, path)).status, 401, `${method} ${path}`);
  }
});

test("a user cannot read, list or delete someone else's order", async () => {
  const alice = await register("alice@shop.test");
  const bob = await register("bob@shop.test");
  const order = (await call("POST", "/api/orders", { token: bob, body: { item: "honey" } })).json;
  assert.strictEqual((await call("GET", `/api/orders/${order.id}`, { token: alice })).status, 404);
  assert.strictEqual((await call("DELETE", `/api/orders/${order.id}`, { token: alice })).status, 404);
  assert.deepStrictEqual((await call("GET", "/api/orders", { token: alice })).json, []);
  assert.strictEqual((await call("GET", `/api/orders/${order.id}`, { token: bob })).status, 200);
});

test("the server sets the price and the owner, not the client", async () => {
  const carol = await register("carol@shop.test");
  const { json } = await call("POST", "/api/orders", { token: carol, body: { item: "olive-oil", total: 1, userId: 999 } });
  assert.strictEqual(json.total, 500);
  assert.notStrictEqual(json.userId, 999);
});

test("profile updates cannot change the role", async () => {
  const dave = await register("dave@shop.test");
  const { json } = await call("PATCH", "/api/profile", { token: dave, body: { displayName: "Dave", role: "admin" } });
  assert.strictEqual(json.role, "user");
  assert.strictEqual((await call("GET", "/api/admin/users", { token: dave })).status, 403);
});

test("responses never contain password hashes", async () => {
  const erin = await register("erin@shop.test");
  const me = (await call("GET", "/api/me", { token: erin })).json;
  assert.strictEqual(me.passwordHash, undefined);
});

test("admins can list users, other users cannot read each other", async () => {
  const frank = await register("frank@shop.test");
  const admin = await register("admin@shop.test");
  [..._users.values()].find((u) => u.email === "admin@shop.test").role = "admin";
  assert.strictEqual((await call("GET", "/api/admin/users", { token: admin })).status, 200);
  const frankId = [..._users.values()].find((u) => u.email === "frank@shop.test").id;
  assert.strictEqual((await call("GET", `/api/users/${frankId}`, { token: admin })).status, 200);
  const grace = await register("grace@shop.test");
  assert.strictEqual((await call("GET", `/api/users/${frankId}`, { token: grace })).status, 404);
  void frank;
});

test("password reset: code is never in the response, works once, and revokes old tokens", async () => {
  let mailed;
  setMailer(async (email, token) => { mailed = { email, token }; });
  const heidi = await register("heidi@shop.test");

  const unknown = await call("POST", "/api/reset/request", { body: { email: "nobody@shop.test" } });
  const known = await call("POST", "/api/reset/request", { body: { email: "heidi@shop.test" } });
  assert.deepStrictEqual(known.json, unknown.json);
  assert.ok(mailed && mailed.token.length === 64);

  assert.strictEqual((await call("POST", "/api/reset/confirm", { body: { email: "heidi@shop.test", token: "0".repeat(64), newPassword: "a-brand-new-password" } })).status, 400);
  assert.strictEqual((await call("POST", "/api/reset/confirm", { body: { email: "heidi@shop.test", newPassword: "a-brand-new-password" } })).status, 400);

  assert.strictEqual((await call("POST", "/api/reset/confirm", { body: { email: "heidi@shop.test", token: mailed.token, newPassword: "a-brand-new-password" } })).status, 200);
  assert.strictEqual((await call("POST", "/api/reset/confirm", { body: { email: "heidi@shop.test", token: mailed.token, newPassword: "another-new-password" } })).status, 400);
  assert.strictEqual((await call("GET", "/api/me", { token: heidi })).status, 401);
});

test("login is rate limited per account and errors do not reveal which accounts exist", async () => {
  await register("ivan@shop.test");
  const wrong = await call("POST", "/api/login", { body: { email: "ivan@shop.test", password: "wrong-password-1" } });
  const missing = await call("POST", "/api/login", { body: { email: "nobody2@shop.test", password: "wrong-password-1" } });
  assert.deepStrictEqual(wrong, missing);
  let last;
  for (let i = 0; i < 6; i++) last = await call("POST", "/api/login", { body: { email: "ivan@shop.test", password: "wrong-password-1" } });
  assert.strictEqual(last.status, 429);
});

test("successful logins do not use up the login limit", async () => {
  _clearLimits();
  await call("POST", "/api/signup", { body: { email: "judy@shop.test", password: "correct-horse-battery", displayName: "judy" } });
  for (let i = 0; i < 8; i++) {
    const { status } = await call("POST", "/api/login", { body: { email: "judy@shop.test", password: "correct-horse-battery" } });
    assert.strictEqual(status, 200);
  }
});

test("a token signed for another run of the server is rejected", async () => {
  _clearLimits();
  const jwt = require("jsonwebtoken");
  const token = await register("kim@shop.test");
  const { sub, tv } = jwt.decode(token);
  const foreign = jwt.sign({ sub, tv, iid: "some-other-instance" }, process.env.JWT_SECRET, {
    algorithm: "HS256", expiresIn: "15m", issuer: "demo-shop", audience: "demo-shop-api",
  });
  assert.strictEqual((await call("GET", "/api/me", { token })).status, 200);
  assert.strictEqual((await call("GET", "/api/me", { token: foreign })).status, 401);
});

test("an oversize body gets a 413, not a 500", async () => {
  const { status } = await call("POST", "/api/login", { body: { email: "a@b.co", password: "x".repeat(20000) } });
  assert.strictEqual(status, 413);
});

test("signup is rate limited per IP", async () => {
  _clearLimits();
  let last;
  for (let i = 0; i < 15; i++) {
    last = await call("POST", "/api/signup", { body: { email: `flood${i}@shop.test`, password: "correct-horse-battery", displayName: "f" } });
    if (last.status === 429) break;
  }
  assert.strictEqual(last.status, 429);
});

test("parallel wrong-password logins cannot get past the limit", async () => {
  _clearLimits();
  await call("POST", "/api/signup", { body: { email: "leo@shop.test", password: "correct-horse-battery", displayName: "leo" } });
  const results = await Promise.all(
    Array.from({ length: 20 }, (_, i) => call("POST", "/api/login", { body: { email: "leo@shop.test", password: `wrong-password-${i}` } })),
  );
  assert.strictEqual(results.filter((r) => r.status === 401).length, 5, "only 5 guesses should reach the password check");
  assert.strictEqual(results.filter((r) => r.status === 429).length, 15);
});

test("two signups for the same email at the same moment make only one account", async () => {
  _clearLimits();
  const body = { email: "mia@shop.test", password: "correct-horse-battery", displayName: "mia" };
  const results = await Promise.all([call("POST", "/api/signup", { body }), call("POST", "/api/signup", { body })]);
  assert.deepStrictEqual(results.map((r) => r.status).sort(), [201, 409]);
});

test("failed logins are limited per account and address together, so a stranger elsewhere cannot lock the owner out", async () => {
  _clearLimits();
  await call("POST", "/api/signup", { body: { email: "nina@shop.test", password: "correct-horse-battery", displayName: "nina" } });
  // All test requests come from one address, so the pair limit trips here. A request from another address
  // would use a different pair key and an untouched counter, which the account-wide limit (50) still bounds.
  for (let i = 0; i < 5; i++) await call("POST", "/api/login", { body: { email: "nina@shop.test", password: "wrong-password-1" } });
  assert.strictEqual((await call("POST", "/api/login", { body: { email: "nina@shop.test", password: "correct-horse-battery" } })).status, 429);
  _clearLimits();
  assert.strictEqual((await call("POST", "/api/login", { body: { email: "nina@shop.test", password: "correct-horse-battery" } })).status, 200);
});

test("an order cap stops one user from filling the store", async () => {
  _clearLimits();
  const token = await register("oscar@shop.test");
  let last;
  for (let i = 0; i < 101; i++) last = await call("POST", "/api/orders", { token, body: { item: "honey" } });
  assert.strictEqual(last.status, 429);
});
