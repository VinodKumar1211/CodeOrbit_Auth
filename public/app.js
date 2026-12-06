// Frontend for the auth app. The token is kept in sessionStorage (cleared when the tab closes).
const $ = (id) => document.getElementById(id);
let mode = "login";

function setMode(next) {
  mode = next;
  const signup = mode === "signup";
  $("title").textContent = signup ? "Create account" : "Log in";
  $("submitBtn").textContent = signup ? "Create account" : "Log in";
  $("nameRow").hidden = !signup;
  $("pwHint").hidden = !signup;
  $("password").autocomplete = signup ? "new-password" : "current-password";
  $("tabLogin").classList.toggle("on", !signup);
  $("tabSignup").classList.toggle("on", signup);
  $("tabLogin").setAttribute("aria-selected", String(!signup));
  $("tabSignup").setAttribute("aria-selected", String(signup));
  showMsg("");
}
function showMsg(text, ok) {
  $("msg").textContent = text;
  $("msg").classList.toggle("ok", Boolean(ok));
}

async function api(url, options = {}) {
  const token = sessionStorage.getItem("token");
  const res = await fetch(url, {
    ...options,
    headers: { "Content-Type": "application/json", ...(token ? { Authorization: "Bearer " + token } : {}) },
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || "Request failed.");
  return data;
}

function showHome(user) {
  $("authView").hidden = true;
  $("homeView").hidden = false;
  $("userName").textContent = user.name;
  $("userEmail").textContent = user.email;
  $("userSince").textContent = new Date(user.createdAt).toLocaleDateString();
}
function showAuth() {
  $("homeView").hidden = true;
  $("authView").hidden = false;
}

$("tabLogin").addEventListener("click", () => setMode("login"));
$("tabSignup").addEventListener("click", () => setMode("signup"));

$("authForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const email = $("email").value.trim();
  const password = $("password").value;
  if (!email || !password) return showMsg("Enter your email and password.");
  $("submitBtn").disabled = true;
  try {
    if (mode === "signup") {
      await api("/api/signup", { method: "POST", body: JSON.stringify({ name: $("name").value, email, password }) });
      setMode("login");
      showMsg("Account created. Log in with your new details.", true);
      $("password").value = "";
    } else {
      const { token, user } = await api("/api/login", { method: "POST", body: JSON.stringify({ email, password }) });
      sessionStorage.setItem("token", token);
      $("authForm").reset();
      showHome(user);
    }
  } catch (err) {
    showMsg(err.message);
  } finally {
    $("submitBtn").disabled = false;
  }
});

$("logoutBtn").addEventListener("click", async () => {
  await api("/api/logout", { method: "POST" }).catch(() => {});
  sessionStorage.removeItem("token");
  showAuth();
  setMode("login");
});

// On page load: if a token exists, ask the protected /api/me route who we are.
(async function init() {
  if (!sessionStorage.getItem("token")) return;
  try {
    const { user } = await api("/api/me");
    showHome(user);
  } catch (e) {
    sessionStorage.removeItem("token"); // expired or invalid
  }
})();
