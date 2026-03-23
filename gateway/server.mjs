/**
 * Paperclip Auth Gateway
 *
 * A standalone reverse proxy with cookie-based auth that sits in front of
 * Paperclip. Designed to replace Caddy basic auth with proper session
 * management that works well on mobile.
 *
 * Lives in gateway/ (gitignored) so upstream Paperclip updates never conflict.
 */

import http from "node:http";
import crypto from "node:crypto";
import { URL } from "node:url";
import Database from "better-sqlite3";
import * as argon2 from "argon2";
import * as cookie from "cookie";
import httpProxy from "http-proxy";

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

const PORT = parseInt(process.env.GATEWAY_PORT || "3200", 10);
const UPSTREAM = process.env.GATEWAY_UPSTREAM || "http://localhost:3100";
const DB_PATH = process.env.GATEWAY_DB || "/gateway-data/gateway.db";
const SESSION_TTL_DAYS = parseInt(process.env.GATEWAY_SESSION_DAYS || "30", 10);
const COOKIE_NAME = "gw_session";
const COOKIE_SECURE = process.env.GATEWAY_COOKIE_SECURE === "true";

// ---------------------------------------------------------------------------
// Database setup
// ---------------------------------------------------------------------------

const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");
db.pragma("busy_timeout = 5000");

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id         TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    email      TEXT UNIQUE NOT NULL COLLATE NOCASE,
    password   TEXT NOT NULL,
    name       TEXT,
    created_at TEXT DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS sessions (
    token      TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    user_agent TEXT,
    ip         TEXT,
    created_at TEXT DEFAULT (datetime('now')),
    expires_at TEXT NOT NULL,
    last_used  TEXT DEFAULT (datetime('now'))
  );

  CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
  CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
`);

// Purge expired sessions on startup and every hour
const purgeExpired = db.prepare(`DELETE FROM sessions WHERE expires_at < datetime('now')`);
purgeExpired.run();
setInterval(() => purgeExpired.run(), 60 * 60 * 1000);

// Prepared statements
const stmts = {
  getUserByEmail: db.prepare(`SELECT * FROM users WHERE email = ?`),
  getUserById: db.prepare(`SELECT id, email, name FROM users WHERE id = ?`),
  createSession: db.prepare(`
    INSERT INTO sessions (token, user_id, user_agent, ip, expires_at)
    VALUES (?, ?, ?, ?, datetime('now', ?))
  `),
  getSession: db.prepare(`
    SELECT s.*, u.email, u.name FROM sessions s
    JOIN users u ON u.id = s.user_id
    WHERE s.token = ? AND s.expires_at > datetime('now')
  `),
  refreshSession: db.prepare(`
    UPDATE sessions
    SET last_used = datetime('now'), expires_at = datetime('now', ?)
    WHERE token = ?
  `),
  deleteSession: db.prepare(`DELETE FROM sessions WHERE token = ?`),
  deleteUserSessions: db.prepare(`DELETE FROM sessions WHERE user_id = ?`),
  createUser: db.prepare(`INSERT INTO users (email, password, name) VALUES (?, ?, ?)`),
  countUsers: db.prepare(`SELECT count(*) as count FROM users`),
};

// ---------------------------------------------------------------------------
// Session helpers
// ---------------------------------------------------------------------------

function sessionTtlModifier() {
  return `+${SESSION_TTL_DAYS} days`;
}

function makeSessionCookie(token, maxAge) {
  return cookie.serialize(COOKIE_NAME, token, {
    httpOnly: true,
    secure: COOKIE_SECURE,
    sameSite: "lax",
    path: "/",
    maxAge,
  });
}

function clearSessionCookie() {
  return cookie.serialize(COOKIE_NAME, "", {
    httpOnly: true,
    secure: COOKIE_SECURE,
    sameSite: "lax",
    path: "/",
    maxAge: 0,
  });
}

function getSessionFromRequest(req) {
  const cookies = cookie.parse(req.headers.cookie || "");
  const token = cookies[COOKIE_NAME];
  if (!token) return null;

  const session = stmts.getSession.get(token);
  if (!session) return null;

  // Refresh session TTL on each use (sliding window)
  stmts.refreshSession.run(sessionTtlModifier(), token);
  return session;
}

async function createSession(userId, req) {
  const token = crypto.randomBytes(32).toString("base64url");
  const ua = req.headers["user-agent"] || "";
  const ip = req.headers["x-forwarded-for"]?.split(",")[0]?.trim() || req.socket.remoteAddress || "";
  stmts.createSession.run(token, userId, ua, ip, sessionTtlModifier());
  return token;
}

// ---------------------------------------------------------------------------
// Request body parser
// ---------------------------------------------------------------------------

function parseBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      try {
        const body = Buffer.concat(chunks).toString();
        const contentType = req.headers["content-type"] || "";
        if (contentType.includes("application/json")) {
          resolve(JSON.parse(body));
        } else if (contentType.includes("application/x-www-form-urlencoded")) {
          resolve(Object.fromEntries(new URLSearchParams(body)));
        } else {
          resolve(body);
        }
      } catch (e) {
        reject(e);
      }
    });
    req.on("error", reject);
  });
}

// ---------------------------------------------------------------------------
// Login page HTML
// ---------------------------------------------------------------------------

function loginPage(error = "", info = "") {
  const { count } = stmts.countUsers.get();
  const allowSignup = count === 0;

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Paperclip — Sign In</title>
  <style>
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0a0a0a;
      color: #e5e5e5;
      min-height: 100dvh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 1rem;
    }
    .card {
      background: #171717;
      border: 1px solid #262626;
      border-radius: 12px;
      padding: 2rem;
      width: 100%;
      max-width: 380px;
    }
    h1 {
      font-size: 1.5rem;
      font-weight: 600;
      margin-bottom: 0.25rem;
      color: #fafafa;
    }
    .subtitle {
      color: #737373;
      font-size: 0.875rem;
      margin-bottom: 1.5rem;
    }
    label {
      display: block;
      font-size: 0.875rem;
      font-weight: 500;
      color: #a3a3a3;
      margin-bottom: 0.375rem;
    }
    input[type="email"], input[type="password"], input[type="text"] {
      width: 100%;
      padding: 0.625rem 0.75rem;
      background: #0a0a0a;
      border: 1px solid #333;
      border-radius: 8px;
      color: #fafafa;
      font-size: 1rem;
      outline: none;
      transition: border-color 0.15s;
      margin-bottom: 1rem;
      -webkit-appearance: none;
    }
    input:focus { border-color: #3b82f6; }
    button {
      width: 100%;
      padding: 0.625rem;
      background: #3b82f6;
      color: #fff;
      border: none;
      border-radius: 8px;
      font-size: 1rem;
      font-weight: 500;
      cursor: pointer;
      transition: background 0.15s;
    }
    button:hover { background: #2563eb; }
    button:active { background: #1d4ed8; }
    .error {
      background: #7f1d1d;
      border: 1px solid #991b1b;
      color: #fca5a5;
      padding: 0.5rem 0.75rem;
      border-radius: 8px;
      font-size: 0.875rem;
      margin-bottom: 1rem;
    }
    .info {
      background: #14532d;
      border: 1px solid #166534;
      color: #86efac;
      padding: 0.5rem 0.75rem;
      border-radius: 8px;
      font-size: 0.875rem;
      margin-bottom: 1rem;
    }
    .toggle {
      text-align: center;
      margin-top: 1rem;
      font-size: 0.8125rem;
      color: #737373;
    }
    .toggle a {
      color: #3b82f6;
      text-decoration: none;
    }
    .toggle a:hover { text-decoration: underline; }
    .logo {
      text-align: center;
      margin-bottom: 1.5rem;
      font-size: 2rem;
    }
  </style>
</head>
<body>
  <div class="card">
    <div class="logo">📎</div>
    <h1 id="title">Sign In</h1>
    <p class="subtitle" id="subtitle">Welcome back</p>

    ${error ? `<div class="error">${escapeHtml(error)}</div>` : ""}
    ${info ? `<div class="info">${escapeHtml(info)}</div>` : ""}

    <form method="POST" action="/gateway/login" id="authForm">
      <div id="nameField" style="display:none">
        <label for="name">Name</label>
        <input type="text" id="name" name="name" autocomplete="name">
      </div>

      <label for="email">Email</label>
      <input type="email" id="email" name="email" required autocomplete="email" autofocus>

      <label for="password">Password</label>
      <input type="password" id="password" name="password" required autocomplete="current-password" minlength="8">

      <input type="hidden" name="action" id="actionField" value="login">

      <button type="submit" id="submitBtn">Sign In</button>
    </form>

    ${allowSignup ? `
    <div class="toggle">
      <span id="toggleText">First time?</span>
      <a href="#" id="toggleLink" onclick="toggleMode(event)">Create account</a>
    </div>
    ` : ""}
  </div>

  <script>
    let isSignup = false;
    function toggleMode(e) {
      e.preventDefault();
      isSignup = !isSignup;
      document.getElementById("title").textContent = isSignup ? "Create Account" : "Sign In";
      document.getElementById("subtitle").textContent = isSignup ? "Set up your account" : "Welcome back";
      document.getElementById("nameField").style.display = isSignup ? "block" : "none";
      document.getElementById("actionField").value = isSignup ? "signup" : "login";
      document.getElementById("submitBtn").textContent = isSignup ? "Create Account" : "Sign In";
      document.getElementById("toggleText").textContent = isSignup ? "Already have an account?" : "First time?";
      document.getElementById("toggleLink").textContent = isSignup ? "Sign in" : "Create account";
      document.getElementById("password").autocomplete = isSignup ? "new-password" : "current-password";
    }
  </script>
</body>
</html>`;
}

function escapeHtml(str) {
  return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

// ---------------------------------------------------------------------------
// Proxy setup
// ---------------------------------------------------------------------------

const proxy = httpProxy.createProxyServer({
  target: UPSTREAM,
  ws: true,
  changeOrigin: true,
  xfwd: true,
});

proxy.on("error", (err, req, res) => {
  console.error("[proxy error]", err.message);
  if (res.writeHead) {
    res.writeHead(502, { "Content-Type": "text/plain" });
    res.end("Bad Gateway — upstream unavailable");
  }
});

// ---------------------------------------------------------------------------
// HTTP Server
// ---------------------------------------------------------------------------

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const path = url.pathname;

  // --- Gateway auth endpoints ---

  if (path === "/gateway/login" && req.method === "GET") {
    const session = getSessionFromRequest(req);
    if (session) {
      res.writeHead(302, { Location: "/" });
      return res.end();
    }
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    return res.end(loginPage());
  }

  if (path === "/gateway/login" && req.method === "POST") {
    try {
      const body = await parseBody(req);
      const { email, password, name, action } = body;

      if (!email || !password) {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        return res.end(loginPage("Email and password are required."));
      }

      if (action === "signup") {
        // Only allow signup when no users exist
        const { count } = stmts.countUsers.get();
        if (count > 0) {
          res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
          return res.end(loginPage("Sign up is disabled. Contact an admin."));
        }
        if (password.length < 8) {
          res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
          return res.end(loginPage("Password must be at least 8 characters."));
        }

        const hash = await argon2.hash(password);
        try {
          stmts.createUser.run(email, hash, name || email.split("@")[0]);
        } catch (e) {
          if (e.message?.includes("UNIQUE")) {
            res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
            return res.end(loginPage("An account with that email already exists."));
          }
          throw e;
        }

        const user = stmts.getUserByEmail.get(email);
        const token = await createSession(user.id, req);
        const maxAge = SESSION_TTL_DAYS * 24 * 60 * 60;
        res.writeHead(302, {
          Location: "/",
          "Set-Cookie": makeSessionCookie(token, maxAge),
        });
        return res.end();
      }

      // Login
      const user = stmts.getUserByEmail.get(email);
      if (!user) {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        return res.end(loginPage("Invalid email or password."));
      }

      const valid = await argon2.verify(user.password, password);
      if (!valid) {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        return res.end(loginPage("Invalid email or password."));
      }

      const token = await createSession(user.id, req);
      const maxAge = SESSION_TTL_DAYS * 24 * 60 * 60;
      const redirectTo = url.searchParams.get("next") || "/";
      res.writeHead(302, {
        Location: redirectTo,
        "Set-Cookie": makeSessionCookie(token, maxAge),
      });
      return res.end();
    } catch (err) {
      console.error("[login error]", err);
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      return res.end(loginPage("Something went wrong. Please try again."));
    }
  }

  if (path === "/gateway/logout") {
    const cookies = cookie.parse(req.headers.cookie || "");
    const token = cookies[COOKIE_NAME];
    if (token) stmts.deleteSession.run(token);
    res.writeHead(302, {
      Location: "/gateway/login",
      "Set-Cookie": clearSessionCookie(),
    });
    return res.end();
  }

  // --- Auth check for all other requests ---

  const session = getSessionFromRequest(req);
  if (!session) {
    // For API/XHR requests, return 401
    const accept = req.headers.accept || "";
    if (
      req.headers["x-requested-with"] ||
      accept.includes("application/json") ||
      path.startsWith("/api/")
    ) {
      res.writeHead(401, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ error: "Unauthorized" }));
    }
    // For browser requests, redirect to login
    res.writeHead(302, { Location: `/gateway/login?next=${encodeURIComponent(req.url)}` });
    return res.end();
  }

  // Refresh the cookie on proxied requests (sliding session)
  const maxAge = SESSION_TTL_DAYS * 24 * 60 * 60;
  const cookieHeader = makeSessionCookie(
    cookie.parse(req.headers.cookie || "")[COOKIE_NAME],
    maxAge,
  );

  // Add gateway user info as headers for Paperclip
  req.headers["x-gateway-user-email"] = session.email;
  req.headers["x-gateway-user-name"] = session.name || "";
  req.headers["x-gateway-user-id"] = session.user_id;

  // Proxy to upstream, refreshing the session cookie
  proxy.web(req, res, {
    headers: { "Set-Cookie": cookieHeader },
  });
});

// WebSocket upgrade support
server.on("upgrade", (req, socket, head) => {
  const session = getSessionFromRequest(req);
  if (!session) {
    socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n");
    socket.destroy();
    return;
  }
  proxy.ws(req, socket, head);
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`[gateway] Auth gateway listening on :${PORT}`);
  console.log(`[gateway] Proxying to ${UPSTREAM}`);
  console.log(`[gateway] Session TTL: ${SESSION_TTL_DAYS} days`);
  console.log(`[gateway] DB: ${DB_PATH}`);
});
