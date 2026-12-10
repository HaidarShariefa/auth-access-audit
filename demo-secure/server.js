// Demo shop API with fake data and in-memory storage.
const express = require("express");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const { promisify } = require("util");

const scrypt = promisify(crypto.scrypt);

const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  throw new Error("JWT_SECRET must be set to a random value of at least 32 characters");
}
const ISSUER = "demo-shop";
const AUDIENCE = "demo-shop-api";
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || "").split(",").filter(Boolean);

const CATALOG = { "olive-oil": 500, honey: 320 };

const users = new Map(); // id -> { id, email, passwordHash, role, displayName, tokenVersion }
const orders = []; // { id, userId, item, total }
const resets = new Map(); // email -> { tokenHash, expiresAt }
const MAX_ORDERS_PER_USER = 100;
const MAX_ORDERS_TOTAL = 50000;
const MAX_USERS = 10000; // the demo keeps everything in memory, so cap it
const INSTANCE_ID = crypto.randomUUID(); // tokens from before a restart are rejected, see issueToken
let nextUserId = 1;
let nextOrderId = 1;
let mailer = async () => {};

// ---------- helpers ----------

// scrypt cost follows the OWASP password storage guidance (N=2^15, r=8, p=3).
// The parameters are stored with each hash, so they can be raised later without breaking old hashes.
const SCRYPT = { N: 32768, r: 8, p: 3, maxmem: 128 * 1024 * 1024 };

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = await scrypt(password, salt, 64, SCRYPT);
  return `scrypt$${SCRYPT.N}$${SCRYPT.r}$${SCRYPT.p}$${salt.toString("hex")}$${hash.toString("hex")}`;
}

async function verifyPassword(password, stored) {
  const [, N, r, p, saltHex, hashHex] = stored.split("$");
  const expected = Buffer.from(hashHex, "hex");
  const actual = await scrypt(password, Buffer.from(saltHex, "hex"), expected.length, {
    N: Number(N), r: Number(r), p: Number(p), maxmem: SCRYPT.maxmem,
  });
  return crypto.timingSafeEqual(actual, expected);
}

const sha256 = (value) => crypto.createHash("sha256").update(value).digest();

// A limiter with `isBlocked` (look only) and `record` (count one event), so a caller can
// choose what to count. Old keys are dropped and the map has a size cap.
function createLimiter(max, windowMs, maxKeys = 10000) {
  const hits = new Map();
  let nextTicket = 1;
  const recent = (key) => {
    const now = Date.now();
    return (hits.get(key) || []).filter((e) => now - e.t < windowMs);
  };
  return {
    clear: () => hits.clear(),
    // Takes back one specific count (used when a login that was counted in advance succeeds).
    undo: (key, ticket) => {
      hits.set(key, recent(key).filter((e) => e.id !== ticket));
    },
    isBlocked: (key) => recent(key).length >= max,
    // Counts one event and returns a ticket that identifies it.
    record: (key) => {
      const list = recent(key);
      const id = nextTicket++;
      list.push({ t: Date.now(), id });
      hits.delete(key);
      hits.set(key, list);
      while (hits.size > maxKeys) hits.delete(hits.keys().next().value);
      return id;
    },
  };
}

const WINDOW = 15 * 60 * 1000;
// Failed-login limits. The tight limit is per account AND address together, so a stranger who types wrong
// passwords for someone else's email only locks out their own address. The wider account-wide limit
// still stops a guessing attack spread over many addresses.
const loginFailsByAccountAndIp = createLimiter(5, WINDOW);
const loginFailsByAccount = createLimiter(50, WINDOW);
const loginFailsByIp = createLimiter(30, WINDOW);
const resetByAccount = createLimiter(5, WINDOW); // counts every request, to bound emails sent
const resetByIp = createLimiter(20, WINDOW);
const signupByIp = createLimiter(10, WINDOW);

// Returns false (and counts the call) once the limit is reached.
function take(limiter, key) {
  if (limiter.isBlocked(key)) return false;
  limiter.record(key);
  return true;
}

const isString = (v, min, max) => typeof v === "string" && v.length >= min && v.length <= max;
const isEmail = (v) => isString(v, 3, 254) && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v);
const isStrongPassword = (v) => isString(v, 12, 128);

function publicUser(u) {
  return { id: u.id, email: u.email, displayName: u.displayName, role: u.role };
}

function issueToken(user) {
  return jwt.sign({ sub: String(user.id), tv: user.tokenVersion, iid: INSTANCE_ID }, JWT_SECRET, {
    algorithm: "HS256",
    expiresIn: "15m",
    issuer: ISSUER,
    audience: AUDIENCE,
  });
}

let dummyHash;
async function getDummyHash() {
  dummyHash = dummyHash || (await hashPassword(crypto.randomBytes(16).toString("hex")));
  return dummyHash;
}

// ---------- app ----------

const app = express();
app.disable("x-powered-by");
// Express 4 does not catch errors thrown inside async handlers. This wraps every route handler so a
// failure becomes a normal 500 response (see the error handler at the bottom) instead of crashing the process.
for (const method of ["get", "post", "patch", "delete"]) {
  const original = app[method].bind(app);
  app[method] = (path, ...handlers) =>
    handlers.length === 0
      ? original(path)
      : original(path, ...handlers.map((h) => (typeof h === "function" ? (req, res, next) => Promise.resolve(h(req, res, next)).catch(next) : h)));
}
// Set TRUST_PROXY to the number of reverse proxies in front of this app (for example 1),
// so req.ip is the real client address. Leave it unset when the app is reached directly.
if (process.env.TRUST_PROXY) app.set("trust proxy", Number(process.env.TRUST_PROXY));
app.use(express.json({ limit: "10kb" }));

app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Cache-Control", "no-store");
  const origin = req.headers.origin;
  if (origin && ALLOWED_ORIGINS.includes(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE");
  }
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

// Default deny: every route below this line requires a login unless it is listed as public.
const PUBLIC = new Set(["POST /api/signup", "POST /api/login", "POST /api/reset/request", "POST /api/reset/confirm"]);

app.use("/api", (req, res, next) => {
  if (PUBLIC.has(`${req.method} /api${req.path}`)) return next();
  const token = (req.headers.authorization || "").replace(/^Bearer /, "");
  try {
    const payload = jwt.verify(token, JWT_SECRET, { algorithms: ["HS256"], issuer: ISSUER, audience: AUDIENCE });
    const user = users.get(Number(payload.sub));
    if (!user || user.tokenVersion !== payload.tv || payload.iid !== INSTANCE_ID) throw new Error("revoked");
    req.user = user; // role and ownership come from the store, never from the token
    next();
  } catch {
    res.status(401).json({ error: "login required" });
  }
});

const requireRole = (role) => (req, res, next) =>
  req.user.role === role ? next() : res.status(403).json({ error: "forbidden" });

// ---------- accounts ----------

app.post("/api/signup", async (req, res) => {
  const { email, password, displayName } = req.body || {};
  if (!isEmail(email) || !isStrongPassword(password) || !isString(displayName, 1, 50)) {
    return res.status(400).json({ error: "invalid input" });
  }
  if (!take(signupByIp, req.ip)) return res.status(429).json({ error: "too many attempts, try again later" });
  if (users.size >= MAX_USERS) return res.status(503).json({ error: "signups are closed" });
  const normalized = email.toLowerCase();
  if ([...users.values()].some((u) => u.email === normalized)) {
    return res.status(409).json({ error: "could not create account" });
  }
  // Only these fields are ever read from the request. The role is always "user".
  const passwordHash = await hashPassword(password);
  // Check again after the slow hash: another signup with the same email may have finished meanwhile.
  if ([...users.values()].some((u) => u.email === normalized)) {
    return res.status(409).json({ error: "could not create account" });
  }
  const user = { id: nextUserId++, email: normalized, passwordHash, role: "user", displayName, tokenVersion: 0 };
  users.set(user.id, user);
  res.status(201).json(publicUser(user));
});

app.post("/api/login", async (req, res) => {
  const { email, password } = req.body || {};
  if (!isEmail(email) || !isString(password, 1, 128)) return res.status(401).json({ error: "invalid credentials" });
  const normalized = email.toLowerCase();
  // Count the attempt BEFORE the slow password check, so parallel requests cannot all slip past the limit.
  // A successful login takes its count back below.
  const pairKey = `${normalized}|${req.ip}`;
  if (loginFailsByIp.isBlocked(req.ip) || loginFailsByAccountAndIp.isBlocked(pairKey) || loginFailsByAccount.isBlocked(normalized)) {
    return res.status(429).json({ error: "too many attempts, try again later" });
  }
  const tickets = [
    [loginFailsByIp, req.ip, loginFailsByIp.record(req.ip)],
    [loginFailsByAccountAndIp, pairKey, loginFailsByAccountAndIp.record(pairKey)],
    [loginFailsByAccount, normalized, loginFailsByAccount.record(normalized)],
  ];
  const user = [...users.values()].find((u) => u.email === normalized);
  // Always do one password check so the response time does not reveal whether the account exists.
  const ok = await verifyPassword(password, user ? user.passwordHash : await getDummyHash());
  if (!user || !ok) return res.status(401).json({ error: "invalid credentials" });
  for (const [limiter, key, ticket] of tickets) limiter.undo(key, ticket);
  res.json({ token: issueToken(user) });
});

app.post("/api/logout-all", (req, res) => {
  req.user.tokenVersion += 1; // invalidates every token issued so far
  res.json({ ok: true });
});

app.get("/api/me", (req, res) => res.json(publicUser(req.user)));

app.get("/api/users/:id", (req, res) => {
  const id = Number(req.params.id);
  const user = users.get(id);
  if (!user || (user.id !== req.user.id && req.user.role !== "admin")) return res.status(404).json({ error: "not found" });
  res.json(publicUser(user));
});

app.patch("/api/profile", (req, res) => {
  const { displayName } = req.body || {};
  if (!isString(displayName, 1, 50)) return res.status(400).json({ error: "invalid input" });
  req.user.displayName = displayName; // the only field a user may change
  res.json(publicUser(req.user));
});

// ---------- password reset ----------

app.post("/api/reset/request", async (req, res) => {
  const { email } = req.body || {};
  if (!isEmail(email)) return res.json({ ok: true });
  const normalized = email.toLowerCase();
  if (!take(resetByIp, req.ip) || !take(resetByAccount, normalized)) return res.status(429).json({ error: "too many attempts, try again later" });
  const user = [...users.values()].find((u) => u.email === normalized);
  if (user) {
    const token = crypto.randomBytes(32).toString("hex");
    resets.set(normalized, { tokenHash: sha256(token), expiresAt: Date.now() + WINDOW });
    // Sent in the background so the response time is the same whether or not the account exists.
    // The token only ever leaves through the mailer.
    Promise.resolve().then(() => mailer(normalized, token)).catch(() => {});
  }
  res.json({ ok: true }); // same answer whether or not the account exists
});

app.post("/api/reset/confirm", async (req, res) => {
  const { email, token, newPassword } = req.body || {};
  if (!isEmail(email) || !isString(token, 64, 64) || !isStrongPassword(newPassword)) {
    return res.status(400).json({ error: "invalid or expired reset" });
  }
  const normalized = email.toLowerCase();
  if (!take(resetByIp, req.ip)) return res.status(429).json({ error: "too many attempts, try again later" });
  const record = resets.get(normalized);
  const user = [...users.values()].find((u) => u.email === normalized);
  if (!record || !user || record.expiresAt < Date.now()) {
    if (record) resets.delete(normalized);
    return res.status(400).json({ error: "invalid or expired reset" });
  }
  // Wrong guesses from other people do not delete the real token. The token is 256 random bits and
  // guesses are limited per IP above, so guessing is not practical.
  if (!crypto.timingSafeEqual(sha256(token), record.tokenHash)) {
    return res.status(400).json({ error: "invalid or expired reset" });
  }
  resets.delete(normalized); // single use
  user.passwordHash = await hashPassword(newPassword);
  user.tokenVersion += 1; // signs out every existing session
  res.json({ ok: true });
});

// ---------- orders ----------

app.post("/api/orders", (req, res) => {
  const { item } = req.body || {};
  if (!isString(item, 1, 50) || !Object.hasOwn(CATALOG, item)) return res.status(400).json({ error: "invalid input" });
  // Caps keep the in-memory demo from being filled up. A real app would use a database and a rate limit.
  if (orders.length >= MAX_ORDERS_TOTAL || orders.filter((o) => o.userId === req.user.id).length >= MAX_ORDERS_PER_USER) {
    return res.status(429).json({ error: "order limit reached" });
  }
  const order = { id: nextOrderId++, userId: req.user.id, item, total: CATALOG[item] }; // price comes from the server
  orders.push(order);
  res.status(201).json(order);
});

app.get("/api/orders", (req, res) => {
  res.json(orders.filter((o) => o.userId === req.user.id));
});

function findOrder(req) {
  const id = Number(req.params.id);
  return orders.find((o) => o.id === id && (o.userId === req.user.id || req.user.role === "admin"));
}

app.get("/api/orders/:id", (req, res) => {
  const order = findOrder(req);
  order ? res.json(order) : res.status(404).json({ error: "not found" });
});

app.delete("/api/orders/:id", (req, res) => {
  const order = findOrder(req);
  if (!order) return res.status(404).json({ error: "not found" });
  orders.splice(orders.indexOf(order), 1);
  res.json({ ok: true });
});

// ---------- admin ----------

app.get("/api/admin/users", requireRole("admin"), (req, res) => {
  res.json([...users.values()].map(publicUser));
});

// ---------- errors ----------

app.use((req, res) => res.status(404).json({ error: "not found" }));
app.use((err, req, res, next) => {
  const status = err.type === "entity.too.large" ? 413 : err.status === 400 || err.type === "entity.parse.failed" ? 400 : 500;
  res.status(status).json({ error: "request failed" });
});

module.exports = {
  app,
  setMailer: (fn) => (mailer = fn),
  _users: users,
  _clearLimits: () => [loginFailsByAccount, loginFailsByAccountAndIp, loginFailsByIp, resetByAccount, resetByIp, signupByIp].forEach((l) => l.clear()),
};

if (require.main === module) {
  app.listen(Number(process.env.PORT) || 3000);
}
