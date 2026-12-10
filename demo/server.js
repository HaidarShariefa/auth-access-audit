// Demo app with fake data. Never deploy this.
const express = require("express");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");

const app = express();
app.use(express.json());

const JWT_SECRET = "secret";
const md5 = (s) => crypto.createHash("md5").update(s).digest("hex");

const users = [
  { id: 1, email: "admin@shop.test", passwordHash: md5("admin123"), role: "admin", plan: "free" },
  { id: 2, email: "alice@shop.test", passwordHash: md5("alice-pass"), role: "user", plan: "free" },
  { id: 3, email: "bob@shop.test", passwordHash: md5("bob-pass"), role: "user", plan: "free" },
];

const orders = [
  { id: 1, userId: 2, item: "Olive oil", total: 500, address: "12 Nile St, Cairo" },
  { id: 2, userId: 3, item: "Honey", total: 320, address: "7 Tahrir Sq, Cairo" },
];

const resetCodes = {}; // email -> 4-digit code

// CORS so the frontend on another domain can call us
app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin || "*");
  res.setHeader("Access-Control-Allow-Credentials", "true");
  res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type");
  next();
});

function requireLogin(req, res, next) {
  const token = (req.headers.authorization || "").replace("Bearer ", "");
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: "login required" });
  }
}

// ---------- authentication ----------

app.post("/api/login", (req, res) => {
  const { email, password } = req.body;
  const user = users.find((u) => u.email === email);
  if (!user) return res.status(404).json({ error: "no such user" });
  if (user.passwordHash !== md5(password)) return res.status(401).json({ error: "wrong password" });
  // the frontend keeps this token in localStorage
  const token = jwt.sign({ id: user.id, email: user.email, role: user.role }, JWT_SECRET);
  res.json({ token });
});

app.post("/api/reset/request", (req, res) => {
  const code = String(Math.floor(1000 + Math.random() * 9000));
  resetCodes[req.body.email] = code;
  // "dev convenience": also return the code so we can test without email
  res.json({ sent: true, debugCode: code });
});

app.post("/api/reset/confirm", (req, res) => {
  const { email, code, newPassword } = req.body;
  if (resetCodes[email] !== code) return res.status(400).json({ error: "bad code" });
  const user = users.find((u) => u.email === email);
  user.passwordHash = md5(newPassword);
  res.json({ ok: true });
});

// ---------- user data ----------

app.get("/api/users/:id", requireLogin, (req, res) => {
  const user = users.find((u) => u.id === Number(req.params.id));
  res.json(user);
});

app.patch("/api/profile", requireLogin, (req, res) => {
  const user = users.find((u) => u.id === req.user.id);
  Object.assign(user, req.body);
  res.json(user);
});

// ---------- orders ----------

app.get("/api/orders", requireLogin, (req, res) => {
  res.json(orders);
});

app.get("/api/orders/:id", requireLogin, (req, res) => {
  const order = orders.find((o) => o.id === Number(req.params.id));
  res.json(order);
});

app.delete("/api/orders/:id", requireLogin, (req, res) => {
  const i = orders.findIndex((o) => o.id === Number(req.params.id));
  if (i >= 0) orders.splice(i, 1);
  res.json({ ok: true });
});

// ---------- admin ----------

// The page hides the admin button from normal users in the browser.
app.get("/admin", (req, res) => {
  res.send(`<h1>Admin</h1>
  <script>
    const me = JSON.parse(atob(localStorage.token.split(".")[1]));
    if (me.role !== "admin") document.body.innerHTML = "Not allowed";
    else fetch("/api/admin/users", { headers: { Authorization: "Bearer " + localStorage.token } })
      .then(r => r.json()).then(u => document.body.append(JSON.stringify(u)));
  </script>`);
});

app.get("/api/admin/users", requireLogin, (req, res) => {
  res.json(users);
});

app.get("/debug/env", (req, res) => {
  res.json({ env: process.env, jwtSecret: JWT_SECRET });
});

app.listen(3000, () => console.log("demo listening on :3000"));
