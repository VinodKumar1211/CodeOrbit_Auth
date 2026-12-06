/**
 * User Authentication (Node.js + Express)
 *  - Passwords are hashed with scrypt (built into Node) and a random salt.
 *  - Login returns a signed token (HMAC-SHA256, expires after 1 hour).
 *  - Users are stored in users.json.
 *
 * Endpoints
 *   POST /api/signup   { name, email, password }
 *   POST /api/login    { email, password }  -> { token, user }
 *   GET  /api/me       Authorization: Bearer <token>  (protected)
 *   POST /api/logout   (client discards the token)
 */
const express = require("express");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;
const USERS_FILE = process.env.USERS_FILE || path.join(__dirname, "users.json");
// In production set a long random value in the SECRET environment variable.
const SECRET = process.env.SECRET || crypto.randomBytes(32).toString("hex");
const TOKEN_TTL_MS = 60 * 60 * 1000;

app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

// ---------- Storage ----------
function readUsers() {
  try { return JSON.parse(fs.readFileSync(USERS_FILE, "utf8")); } catch (e) { return []; }
}
function writeUsers(users) {
  fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2));
}

// ---------- Password hashing ----------
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${hash}`;
}
function verifyPassword(password, stored) {
  const [salt, hash] = stored.split(":");
  const attempt = crypto.scryptSync(password, salt, 64);
  return crypto.timingSafeEqual(attempt, Buffer.from(hash, "hex"));
}

// ---------- Tokens ----------
const b64 = (obj) => Buffer.from(JSON.stringify(obj)).toString("base64url");
function sign(data) {
  return crypto.createHmac("sha256", SECRET).update(data).digest("base64url");
}
function createToken(user) {
  const payload = b64({ id: user.id, exp: Date.now() + TOKEN_TTL_MS });
  return `${payload}.${sign(payload)}`;
}
function readToken(token) {
  const [payload, signature] = String(token).split(".");
  if (!payload || !signature) return null;
  const expected = sign(payload);
  const a = Buffer.from(signature), b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null; // tampered
  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString());
    return data.exp > Date.now() ? data : null; // expired -> null
  } catch (e) { return null; }
}

// ---------- Middleware: protect routes ----------
function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const data = header.startsWith("Bearer ") ? readToken(header.slice(7)) : null;
  if (!data) return res.status(401).json({ error: "Please log in to continue." });
  const user = readUsers().find((u) => u.id === data.id);
  if (!user) return res.status(401).json({ error: "Account no longer exists." });
  req.user = user;
  next();
}
const publicUser = (u) => ({ id: u.id, name: u.name, email: u.email, createdAt: u.createdAt });

// ---------- Routes ----------
app.post("/api/signup", (req, res) => {
  const { name, email, password } = req.body || {};
  if (typeof name !== "string" || name.trim().length < 2) return res.status(400).json({ error: "Enter your name (at least 2 characters)." });
  if (typeof email !== "string" || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) return res.status(400).json({ error: "Enter a valid email address." });
  if (typeof password !== "string" || password.length < 8) return res.status(400).json({ error: "Password must be at least 8 characters." });

  const users = readUsers();
  const cleanEmail = email.trim().toLowerCase();
  if (users.some((u) => u.email === cleanEmail)) return res.status(409).json({ error: "An account with this email already exists." });

  const user = {
    id: crypto.randomUUID(),
    name: name.trim(),
    email: cleanEmail,
    password: hashPassword(password), // never store the plain password
    createdAt: new Date().toISOString(),
  };
  users.push(user);
  writeUsers(users);
  res.status(201).json({ message: "Account created. You can log in now.", user: publicUser(user) });
});

app.post("/api/login", (req, res) => {
  const { email, password } = req.body || {};
  const user = typeof email === "string" && readUsers().find((u) => u.email === email.trim().toLowerCase());
  // Same message for unknown email and wrong password so attackers can't tell which was wrong.
  if (!user || typeof password !== "string" || !verifyPassword(password, user.password)) {
    return res.status(401).json({ error: "Email or password is incorrect." });
  }
  res.json({ token: createToken(user), user: publicUser(user) });
});

app.get("/api/me", requireAuth, (req, res) => res.json({ user: publicUser(req.user) }));

app.post("/api/logout", (req, res) => res.json({ message: "Logged out." }));

// ---------- Errors ----------
app.use("/api", (req, res) => res.status(404).json({ error: "Route not found." }));
app.use((err, req, res, next) => {
  if (err.type === "entity.parse.failed" || err instanceof SyntaxError) return res.status(400).json({ error: "Invalid JSON in request body." });
  console.error(err);
  res.status(500).json({ error: "Something went wrong on the server." });
});

if (require.main === module) {
  app.listen(PORT, () => console.log(`Auth app running at http://localhost:${PORT}`));
}
module.exports = app;
