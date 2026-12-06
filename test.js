// End-to-end signup -> login -> protected route test: node test.js
const assert = require("assert");
const os = require("os");
const path = require("path");
process.env.USERS_FILE = path.join(os.tmpdir(), `users-test-${Date.now()}.json`);
const fs = require("fs");
const app = require("./server");

const server = app.listen(0, async () => {
  const base = `http://localhost:${server.address().port}`;
  const call = async (method, url, body, token) => {
    const res = await fetch(base + url, {
      method,
      headers: { "Content-Type": "application/json", ...(token ? { Authorization: "Bearer " + token } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    return { status: res.status, body: await res.json() };
  };
  try {
    const user = { name: "Asha", email: "Asha@Example.com", password: "supersecret1" };
    let r = await call("POST", "/api/signup", user);
    assert.strictEqual(r.status, 201);
    assert.ok(!("password" in r.body.user), "password must not be returned");
    assert.ok(!fs.readFileSync(process.env.USERS_FILE, "utf8").includes("supersecret1"), "password must be hashed on disk");
    r = await call("POST", "/api/signup", user); assert.strictEqual(r.status, 409);
    r = await call("POST", "/api/signup", { ...user, email: "b@c.com", password: "short" }); assert.strictEqual(r.status, 400);
    r = await call("POST", "/api/signup", { ...user, email: "nope" }); assert.strictEqual(r.status, 400);
    r = await call("POST", "/api/login", { email: "asha@example.com", password: "wrongpass1" }); assert.strictEqual(r.status, 401);
    r = await call("POST", "/api/login", { email: "ghost@example.com", password: "supersecret1" }); assert.strictEqual(r.status, 401);
    r = await call("POST", "/api/login", { email: "ASHA@example.com", password: "supersecret1" });
    assert.strictEqual(r.status, 200); const token = r.body.token; assert.ok(token);
    r = await call("GET", "/api/me"); assert.strictEqual(r.status, 401);
    r = await call("GET", "/api/me", null, token + "x"); assert.strictEqual(r.status, 401);
    r = await call("GET", "/api/me", null, token);
    assert.strictEqual(r.status, 200); assert.strictEqual(r.body.user.name, "Asha");
    console.log("All Auth tests passed.");
  } catch (e) { console.error("TEST FAILED:", e.message); process.exitCode = 1; }
  finally { server.close(); }
});
