/**
 * IDSP Quetta — Learning, Leadership & Community Development (Informational Portal)
 * Single-file Cloudflare Worker with embedded HTML/CSS/JS and Cloudflare D1 backend.
 *
 * Required Cloudflare Bindings & Secrets:
 * - D1 Database binding: DB
 * - Secret: ADMIN_PASSWORD
 * - Secret: SESSION_SECRET
 */

const CREATE_APPLICATIONS_TABLE_SQL = `
CREATE TABLE IF NOT EXISTS applications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  full_name TEXT NOT NULL,
  phone TEXT NOT NULL,
  email TEXT NOT NULL,
  age INTEGER,
  course TEXT,
  city TEXT,
  introduction TEXT,
  status TEXT NOT NULL DEFAULT 'Pending',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`.trim();

const CREATE_LOGIN_ATTEMPTS_TABLE_SQL = `
CREATE TABLE IF NOT EXISTS login_attempts (
  ip TEXT PRIMARY KEY,
  attempts INTEGER NOT NULL DEFAULT 0,
  last_attempt INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0
);
`.trim();

const SESSION_COOKIE_NAME = "idsp_admin_session";
const SESSION_TTL_SECONDS = 8 * 60 * 60; // 8 hours
const MAX_LOGIN_ATTEMPTS = 5;
const LOCKOUT_WINDOW_MS = 15 * 60 * 1000; // 15 minutes

const ALLOWED_COURSES = new Set([
  "Transformative Citizenship Course",
  "Development Studies Course",
]);

const ALLOWED_STATUSES = new Set(["Pending", "Approved", "Rejected"]);

// Isolate-level fallback for login rate limiting if D1 is unavailable
const memoryLoginAttempts = new Map();
let schemaInitialized = false;

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method.toUpperCase();

    try {
      // Handle API routes
      if (path.startsWith("/api/")) {
        return await handleApiRequest(request, env, url, path, method);
      }

      // Serve main informational website at "/"
      if (path === "/" && (method === "GET" || method === "HEAD")) {
        const nonce = generateHexNonce(16);
        const html = renderWebsiteHtml(nonce);
        const headers = buildHtmlHeaders(nonce);
        if (method === "HEAD") {
          return new Response(null, { status: 200, headers });
        }
        return new Response(html, { status: 200, headers });
      }

      // Unknown routes return proper 404
      return new Response(renderNotFoundHtml(path), {
        status: 404,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "X-Content-Type-Options": "nosniff",
          "Referrer-Policy": "strict-origin-when-cross-origin",
          "Cache-Control": "no-store",
        },
      });
    } catch (err) {
      if (path.startsWith("/api/")) {
        return jsonResponse(
          { ok: false, error: "An unexpected server error occurred." },
          500
        );
      }
      return new Response("Internal Server Error", {
        status: 500,
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      });
    }
  },
};

/* ============================================================================
   API ROUTER
============================================================================ */

async function handleApiRequest(request, env, url, path, method) {
  // Public: Submit application
  if (path === "/api/applications" && method === "POST") {
    return await handleCreateApplication(request, env, url);
  }

  // Admin: Login
  if (path === "/api/admin/login" && method === "POST") {
    return await handleAdminLogin(request, env, url);
  }

  // Admin: Logout
  if (path === "/api/admin/logout" && method === "POST") {
    if (!verifySameOrigin(request, url)) {
      return jsonResponse({ ok: false, error: "Cross-origin request rejected." }, 403);
    }
    return new Response(JSON.stringify({ ok: true, message: "Logged out." }), {
      status: 200,
      headers: {
        ...jsonHeaders(),
        "Set-Cookie": buildSessionCookie("", 0),
      },
    });
  }

  // Admin: List applications
  if (path === "/api/admin/applications" && method === "GET") {
    const auth = await requireAdminSession(request, env);
    if (!auth.ok) {
      return jsonResponse({ ok: false, error: auth.error }, auth.status);
    }
    return await handleListApplications(env, url);
  }

  // Admin: Update application status
  const patchMatch = path.match(/^\/api\/admin\/applications\/(\d+)$/);
  if (patchMatch && method === "PATCH") {
    if (!verifySameOrigin(request, url)) {
      return jsonResponse({ ok: false, error: "Cross-origin request rejected." }, 403);
    }
    const auth = await requireAdminSession(request, env);
    if (!auth.ok) {
      return jsonResponse({ ok: false, error: auth.error }, auth.status);
    }
    const id = Number(patchMatch[1]);
    return await handleUpdateApplicationStatus(request, env, id);
  }

  // Method not allowed or unknown API endpoint
  return jsonResponse({ ok: false, error: "API endpoint not found." }, 404);
}

/* ============================================================================
   DATABASE INITIALIZATION & HELPERS
============================================================================ */

async function ensureDatabaseReady(env) {
  if (!env || !env.DB || typeof env.DB.prepare !== "function") {
    return {
      ok: false,
      status: 503,
      error:
        "Cloudflare D1 database binding (DB) is not configured. Please bind a D1 database named DB in your Worker settings.",
    };
  }

  if (!schemaInitialized) {
    await env.DB.prepare(CREATE_APPLICATIONS_TABLE_SQL).run();
    await env.DB.prepare(CREATE_LOGIN_ATTEMPTS_TABLE_SQL).run();
    schemaInitialized = true;
  }

  return { ok: true };
}

async function handleCreateApplication(request, env, url) {
  if (!verifySameOrigin(request, url)) {
    return jsonResponse({ ok: false, error: "Cross-origin request rejected." }, 403);
  }

  const dbCheck = await ensureDatabaseReady(env);
  if (!dbCheck.ok) {
    return jsonResponse({ ok: false, error: dbCheck.error }, dbCheck.status);
  }

  const body = await safeParseJson(request);
  if (!body || typeof body !== "object") {
    return jsonResponse({ ok: false, error: "Invalid JSON request body." }, 400);
  }

  const fullName = cleanText(body.full_name, 120);
  const phone = cleanText(body.phone, 40);
  const email = cleanText(body.email, 160).toLowerCase();
  const course = cleanText(body.course, 120);
  const city = cleanText(body.city, 100);
  const introduction = cleanText(body.introduction, 1500);
  const ageNum = Number(body.age);

  const errors = [];

  if (fullName.length < 2 || fullName.length > 120) {
    errors.push("Full name must be between 2 and 120 characters.");
  }
  if (!/^[+\d][\d\s\-().]{6,24}$/.test(phone)) {
    errors.push("Please enter a valid phone number (7 to 25 digits/characters).");
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
    errors.push("Please enter a valid email address.");
  }
  if (!Number.isInteger(ageNum) || ageNum < 8 || ageNum > 90) {
    errors.push("Age must be a whole number between 8 and 90.");
  }
  if (!ALLOWED_COURSES.has(course)) {
    errors.push("Please select a valid course option.");
  }
  if (city.length < 2 || city.length > 100) {
    errors.push("City or district must be between 2 and 100 characters.");
  }
  if (introduction.length < 15 || introduction.length > 1500) {
    errors.push("Short introduction must be between 15 and 1500 characters.");
  }

  if (errors.length > 0) {
    return jsonResponse({ ok: false, error: errors[0], errors }, 400);
  }

  const insertStmt = env.DB.prepare(
    `INSERT INTO applications (full_name, phone, email, age, course, city, introduction, status)
     VALUES (?, ?, ?, ?, ?, ?, ?, 'Pending')`
  ).bind(fullName, phone, email, ageNum, course, city, introduction);

  const result = await insertStmt.run();
  if (!result || result.success === false) {
    return jsonResponse(
      { ok: false, error: "Could not save application to database." },
      500
    );
  }

  const savedId =
    result.meta && typeof result.meta.last_row_id === "number"
      ? result.meta.last_row_id
      : null;

  return jsonResponse(
    {
      ok: true,
      id: savedId,
      message:
        "Your informational inquiry / registration has been recorded successfully.",
    },
    201
  );
}

async function handleListApplications(env, url) {
  const dbCheck = await ensureDatabaseReady(env);
  if (!dbCheck.ok) {
    return jsonResponse({ ok: false, error: dbCheck.error }, dbCheck.status);
  }

  const statusParam = cleanText(url.searchParams.get("status") || "", 30);
  const queryParam = cleanText(url.searchParams.get("q") || "", 100);

  let sql =
    "SELECT id, full_name, phone, email, age, course, city, introduction, status, created_at FROM applications";
  const conditions = [];
  const bindings = [];

  if (statusParam && statusParam !== "All") {
    if (!ALLOWED_STATUSES.has(statusParam)) {
      return jsonResponse({ ok: false, error: "Invalid status filter." }, 400);
    }
    conditions.push("status = ?");
    bindings.push(statusParam);
  }

  if (queryParam) {
    const likePattern = "%" + queryParam + "%";
    conditions.push(
      "(full_name LIKE ? OR email LIKE ? OR phone LIKE ? OR city LIKE ? OR course LIKE ?)"
    );
    bindings.push(likePattern, likePattern, likePattern, likePattern, likePattern);
  }

  if (conditions.length > 0) {
    sql += " WHERE " + conditions.join(" AND ");
  }
  sql += " ORDER BY datetime(created_at) DESC, id DESC LIMIT 500";

  const listStmt =
    bindings.length > 0
      ? env.DB.prepare(sql).bind(...bindings)
      : env.DB.prepare(sql);
  const listResult = await listStmt.all();

  const countsResult = await env.DB.prepare(
    `SELECT
       COUNT(*) AS total,
       SUM(CASE WHEN status = 'Pending' THEN 1 ELSE 0 END) AS pending,
       SUM(CASE WHEN status = 'Approved' THEN 1 ELSE 0 END) AS approved,
       SUM(CASE WHEN status = 'Rejected' THEN 1 ELSE 0 END) AS rejected
     FROM applications`
  ).first();

  return jsonResponse({
    ok: true,
    applications: Array.isArray(listResult?.results) ? listResult.results : [],
    counts: {
      total: Number(countsResult?.total || 0),
      pending: Number(countsResult?.pending || 0),
      approved: Number(countsResult?.approved || 0),
      rejected: Number(countsResult?.rejected || 0),
    },
  });
}

async function handleUpdateApplicationStatus(request, env, id) {
  if (!Number.isInteger(id) || id <= 0) {
    return jsonResponse({ ok: false, error: "Invalid application ID." }, 400);
  }

  const dbCheck = await ensureDatabaseReady(env);
  if (!dbCheck.ok) {
    return jsonResponse({ ok: false, error: dbCheck.error }, dbCheck.status);
  }

  const body = await safeParseJson(request);
  const status = cleanText(body?.status || "", 30);

  if (!ALLOWED_STATUSES.has(status)) {
    return jsonResponse(
      { ok: false, error: "Status must be Pending, Approved, or Rejected." },
      400
    );
  }

  const existing = await env.DB.prepare(
    "SELECT id FROM applications WHERE id = ?"
  )
    .bind(id)
    .first();

  if (!existing) {
    return jsonResponse({ ok: false, error: "Application not found." }, 404);
  }

  await env.DB.prepare("UPDATE applications SET status = ? WHERE id = ?")
    .bind(status, id)
    .run();

  const updated = await env.DB.prepare(
    "SELECT id, full_name, phone, email, age, course, city, introduction, status, created_at FROM applications WHERE id = ?"
  )
    .bind(id)
    .first();

  return jsonResponse({
    ok: true,
    application: updated,
    message: "Application status updated to " + status + ".",
  });
}

/* ============================================================================
   ADMIN AUTHENTICATION, RATE LIMITING & SIGNED COOKIES
============================================================================ */

async function handleAdminLogin(request, env, url) {
  if (!verifySameOrigin(request, url)) {
    return jsonResponse({ ok: false, error: "Cross-origin request rejected." }, 403);
  }

  if (
    !env ||
    typeof env.ADMIN_PASSWORD !== "string" ||
    env.ADMIN_PASSWORD.length === 0
  ) {
    return jsonResponse(
      {
        ok: false,
        error:
          "ADMIN_PASSWORD secret is not configured on this Worker. Add it in Cloudflare Worker Settings > Variables and Secrets.",
      },
      503
    );
  }

  if (
    !env.SESSION_SECRET ||
    typeof env.SESSION_SECRET !== "string" ||
    env.SESSION_SECRET.length < 16
  ) {
    return jsonResponse(
      {
        ok: false,
        error:
          "SESSION_SECRET secret is missing or too short (minimum 16 characters). Configure it in Cloudflare Worker Settings.",
      },
      503
    );
  }

  const clientIp = getClientIp(request);
  const rateCheck = await checkLoginRateLimit(env, clientIp);
  if (rateCheck.blocked) {
    return new Response(
      JSON.stringify({
        ok: false,
        error:
          "Too many failed login attempts. Please wait before trying again.",
        retryAfterSeconds: rateCheck.retryAfterSeconds,
      }),
      {
        status: 429,
        headers: {
          ...jsonHeaders(),
          "Retry-After": String(rateCheck.retryAfterSeconds),
        },
      }
    );
  }

  const body = await safeParseJson(request);
  const submittedPassword =
    body && typeof body.password === "string" ? body.password : "";

  if (!submittedPassword) {
    return jsonResponse({ ok: false, error: "Password is required." }, 400);
  }

  const isMatch = await timingSafeCompareStrings(
    submittedPassword,
    env.ADMIN_PASSWORD
  );

  if (!isMatch) {
    const failureState = await recordFailedLogin(env, clientIp);
    const remaining = Math.max(0, MAX_LOGIN_ATTEMPTS - failureState.attempts);
    return jsonResponse(
      {
        ok: false,
        error:
          remaining > 0
            ? "Invalid administrator password. " +
              remaining +
              " attempt(s) remaining before temporary cooldown."
            : "Too many failed login attempts. Access temporarily paused for 15 minutes.",
      },
      401
    );
  }

  await clearLoginFailures(env, clientIp);

  const token = await createSignedSessionToken(env.SESSION_SECRET);
  return new Response(
    JSON.stringify({ ok: true, message: "Authenticated successfully." }),
    {
      status: 200,
      headers: {
        ...jsonHeaders(),
        "Set-Cookie": buildSessionCookie(token, SESSION_TTL_SECONDS),
      },
    }
  );
}

async function requireAdminSession(request, env) {
  if (!env || typeof env.SESSION_SECRET !== "string" || !env.SESSION_SECRET) {
    return {
      ok: false,
      status: 503,
      error: "SESSION_SECRET is not configured on this Worker.",
    };
  }

  const cookies = parseCookies(request.headers.get("Cookie") || "");
  const token = cookies[SESSION_COOKIE_NAME];
  if (!token) {
    return { ok: false, status: 401, error: "Authentication required." };
  }

  const valid = await verifySignedSessionToken(token, env.SESSION_SECRET);
  if (!valid) {
    return {
      ok: false,
      status: 401,
      error: "Session expired or invalid. Please sign in again.",
    };
  }

  return { ok: true };
}

async function checkLoginRateLimit(env, ip) {
  const now = Date.now();

  // Check D1 table if bound
  if (env && env.DB && typeof env.DB.prepare === "function") {
    try {
      await ensureDatabaseReady(env);
      const row = await env.DB.prepare(
        "SELECT attempts, last_attempt, locked_until FROM login_attempts WHERE ip = ?"
      )
        .bind(ip)
        .first();
      if (row && Number(row.locked_until) > now) {
        return {
          blocked: true,
          retryAfterSeconds: Math.ceil((Number(row.locked_until) - now) / 1000),
        };
      }
      return { blocked: false, retryAfterSeconds: 0 };
    } catch (_) {
      // Fall back to isolate memory map
    }
  }

  const mem = memoryLoginAttempts.get(ip);
  if (mem && mem.lockedUntil > now) {
    return {
      blocked: true,
      retryAfterSeconds: Math.ceil((mem.lockedUntil - now) / 1000),
    };
  }
  return { blocked: false, retryAfterSeconds: 0 };
}

async function recordFailedLogin(env, ip) {
  const now = Date.now();
  let attempts = 1;
  let lockedUntil = 0;

  if (env && env.DB && typeof env.DB.prepare === "function") {
    try {
      await ensureDatabaseReady(env);
      const row = await env.DB.prepare(
        "SELECT attempts, last_attempt FROM login_attempts WHERE ip = ?"
      )
        .bind(ip)
        .first();

      if (row && now - Number(row.last_attempt) <= LOCKOUT_WINDOW_MS) {
        attempts = Number(row.attempts) + 1;
      } else {
        attempts = 1;
      }
      if (attempts >= MAX_LOGIN_ATTEMPTS) {
        lockedUntil = now + LOCKOUT_WINDOW_MS;
      }

      await env.DB.prepare(
        `INSERT INTO login_attempts (ip, attempts, last_attempt, locked_until)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(ip) DO UPDATE SET
           attempts = excluded.attempts,
           last_attempt = excluded.last_attempt,
           locked_until = excluded.locked_until`
      )
        .bind(ip, attempts, now, lockedUntil)
        .run();

      return { attempts, lockedUntil };
    } catch (_) {
      // Fall back to isolate memory map
    }
  }

  const prev = memoryLoginAttempts.get(ip);
  if (prev && now - prev.lastAttempt <= LOCKOUT_WINDOW_MS) {
    attempts = prev.attempts + 1;
  }
  if (attempts >= MAX_LOGIN_ATTEMPTS) {
    lockedUntil = now + LOCKOUT_WINDOW_MS;
  }
  memoryLoginAttempts.set(ip, { attempts, lastAttempt: now, lockedUntil });
  return { attempts, lockedUntil };
}

async function clearLoginFailures(env, ip) {
  memoryLoginAttempts.delete(ip);
  if (env && env.DB && typeof env.DB.prepare === "function") {
    try {
      await env.DB.prepare("DELETE FROM login_attempts WHERE ip = ?")
        .bind(ip)
        .run();
    } catch (_) {
      // Ignore cleanup errors
    }
  }
}

async function createSignedSessionToken(secret) {
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = {
    role: "admin",
    iat: nowSec,
    exp: nowSec + SESSION_TTL_SECONDS,
    jti: generateHexNonce(12),
  };
  const payloadB64 = base64UrlEncode(new TextEncoder().encode(JSON.stringify(payload)));
  const key = await importHmacKey(secret);
  const sigBuffer = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(payloadB64)
  );
  const sigB64 = base64UrlEncode(new Uint8Array(sigBuffer));
  return payloadB64 + "." + sigB64;
}

async function verifySignedSessionToken(token, secret) {
  const parts = String(token).split(".");
  if (parts.length !== 2) return false;
  const [payloadB64, sigB64] = parts;
  if (!payloadB64 || !sigB64) return false;

  const sigBytes = base64UrlDecode(sigB64);
  if (!sigBytes) return false;

  const key = await importHmacKey(secret);
  const validSig = await crypto.subtle.verify(
    "HMAC",
    key,
    sigBytes,
    new TextEncoder().encode(payloadB64)
  );
  if (!validSig) return false;

  try {
    const payloadBytes = base64UrlDecode(payloadB64);
    if (!payloadBytes) return false;
    const payload = JSON.parse(new TextDecoder().decode(payloadBytes));
    const nowSec = Math.floor(Date.now() / 1000);
    return (
      payload &&
      payload.role === "admin" &&
      typeof payload.exp === "number" &&
      payload.exp > nowSec
    );
  } catch (_) {
    return false;
  }
}

async function importHmacKey(secret) {
  return await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

async function timingSafeCompareStrings(a, b) {
  const enc = new TextEncoder();
  const digestA = new Uint8Array(
    await crypto.subtle.digest("SHA-256", enc.encode(a))
  );
  const digestB = new Uint8Array(
    await crypto.subtle.digest("SHA-256", enc.encode(b))
  );
  let diff = 0;
  for (let i = 0; i < digestA.length; i++) {
    diff |= digestA[i] ^ digestB[i];
  }
  return diff === 0;
}

/* ============================================================================
   UTILITIES
============================================================================ */

function buildSessionCookie(value, maxAgeSeconds) {
  return (
    SESSION_COOKIE_NAME +
    "=" +
    value +
    "; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=" +
    String(maxAgeSeconds)
  );
}

function parseCookies(cookieHeader) {
  const result = {};
  if (!cookieHeader) return result;
  const pairs = cookieHeader.split(";");
  for (const pair of pairs) {
    const idx = pair.indexOf("=");
    if (idx === -1) continue;
    const key = pair.slice(0, idx).trim();
    const val = pair.slice(idx + 1).trim();
    if (key) result[key] = val;
  }
  return result;
}

function verifySameOrigin(request, url) {
  const origin = request.headers.get("Origin");
  if (origin) {
    return origin === url.origin;
  }
  const referer = request.headers.get("Referer");
  if (referer) {
    try {
      return new URL(referer).origin === url.origin;
    } catch (_) {
      return false;
    }
  }
  return true;
}

function getClientIp(request) {
  const cfIp = request.headers.get("CF-Connecting-IP");
  if (cfIp) return cfIp.trim().slice(0, 64);
  const xff = request.headers.get("X-Forwarded-For");
  if (xff) return xff.split(",")[0].trim().slice(0, 64);
  return "unknown";
}

function cleanText(value, maxLen) {
  if (typeof value !== "string") return "";
  return value.replace(/\s+/g, " ").trim().slice(0, maxLen);
}

async function safeParseJson(request) {
  try {
    const text = await request.text();
    if (!text || text.length > 32768) return null;
    return JSON.parse(text);
  } catch (_) {
    return null;
  }
}

function generateHexNonce(byteLength) {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function base64UrlEncode(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlDecode(str) {
  try {
    const padded =
      str.replace(/-/g, "+").replace(/_/g, "/") +
      "===".slice((str.length + 3) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch (_) {
    return null;
  }
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function jsonHeaders() {
  return {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
  };
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: jsonHeaders(),
  });
}

function buildHtmlHeaders(nonce) {
  const csp = [
    "default-src 'self'",
    "script-src 'self' 'nonce-" + nonce + "'",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com",
    "img-src 'self' data: https:",
    "connect-src 'self'",
    "frame-ancestors 'self'",
    "base-uri 'self'",
    "form-action 'self'",
  ].join("; ");

  return {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Security-Policy": csp,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cache-Control": "no-store",
  };
}

function renderNotFoundHtml(path) {
  const safePath = escapeHtml(path);
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>404 — Page Not Found | IDSP Quetta Informational Portal</title>
  <style>
    body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: #FAF9F6; color: #0B1D35; display: flex; min-height: 100vh; align-items: center; justify-content: center; padding: 24px; }
    .box { max-width: 520px; background: #FFFFFF; border: 1px solid #E2E8F0; border-radius: 16px; padding: 40px; text-align: center; box-shadow: 0 12px 32px rgba(11, 29, 53, 0.06); }
    .code { font-size: 13px; letter-spacing: 0.14em; color: #0F6B46; font-weight: 700; margin-bottom: 12px; }
    h1 { margin: 0 0 12px; font-size: 28px; }
    p { margin: 0 0 24px; color: #475569; line-height: 1.6; }
    a { display: inline-block; padding: 12px 24px; background: #0F6B46; color: #FFFFFF; text-decoration: none; border-radius: 8px; font-weight: 600; }
    a:hover { background: #0A5235; }
  </style>
</head>
<body>
  <div class="box">
    <div class="code">ERROR 404</div>
    <h1>Page Not Found</h1>
    <p>The requested route (<code>${safePath}</code>) does not exist on this informational portal.</p>
    <a href="/">Return to Home</a>
  </div>
</body>
</html>`;
}

/* ============================================================================
   EMBEDDED SVG ARTWORK DATA URIS (Zero external broken links, cultural scenes)
============================================================================ */

function svgDataUri(svgMarkup) {
  return "data:image/svg+xml;charset=utf-8," + encodeURIComponent(svgMarkup.trim());
}

const ART_HERO_CAMPUS = svgDataUri(`
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 580" role="img" aria-label="Quetta Valley Open Learning Campus Illustration">
  <defs>
    <linearGradient id="sky" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#0B1D35"/>
      <stop offset="55%" stop-color="#17385C"/>
      <stop offset="100%" stop-color="#275B64"/>
    </linearGradient>
    <linearGradient id="sun" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#F6D365"/>
      <stop offset="100%" stop-color="#C59B27"/>
    </linearGradient>
    <linearGradient id="earth" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#D9C39E"/>
      <stop offset="100%" stop-color="#B89B72"/>
    </linearGradient>
  </defs>
  <rect width="960" height="580" fill="url(#sky)"/>
  <circle cx="760" cy="145" r="56" fill="url(#sun)" opacity="0.92"/>
  <circle cx="760" cy="145" r="88" fill="#F6D365" opacity="0.14"/>
  <!-- Chiltan & Koh-e-Murdar Mountain Range -->
  <path d="M0 365 L120 250 L235 315 L360 205 L490 295 L635 190 L775 280 L885 220 L960 275 L960 440 L0 440 Z" fill="#132D49"/>
  <path d="M0 390 L165 295 L290 345 L430 255 L560 330 L710 250 L850 325 L960 290 L960 450 L0 450 Z" fill="#1E435A"/>
  <!-- Foreground Valley -->
  <path d="M0 420 Q480 395 960 420 L960 580 L0 580 Z" fill="#0F6B46"/>
  <path d="M0 455 Q480 432 960 462 L960 580 L0 580 Z" fill="#0B5034"/>
  <!-- Mud-Brick Sustainable Campus Domes & Arches -->
  <g transform="translate(170, 295)">
    <rect x="40" y="75" width="540" height="95" rx="6" fill="url(#earth)"/>
    <path d="M120 75 Q175 18 230 75 Z" fill="#E3CFA9"/>
    <path d="M245 75 Q310 2 375 75 Z" fill="#EAD7B4"/>
    <path d="M390 75 Q445 18 500 75 Z" fill="#E3CFA9"/>
    <!-- Traditional Arched Portals -->
    <path d="M92 170 L92 122 Q112 100 132 122 L132 170 Z" fill="#0B1D35"/>
    <path d="M168 170 L168 122 Q188 100 208 122 L208 170 Z" fill="#0B1D35"/>
    <path d="M286 170 L286 112 Q310 86 334 112 L334 170 Z" fill="#0B1D35"/>
    <path d="M412 170 L412 122 Q432 100 452 122 L452 170 Z" fill="#0B1D35"/>
    <path d="M488 170 L488 122 Q508 100 528 122 L528 170 Z" fill="#0B1D35"/>
    <!-- Warm Interior Lantern Glow -->
    <circle cx="310" cy="135" r="14" fill="#F6D365" opacity="0.75"/>
    <circle cx="188" cy="140" r="8" fill="#F6D365" opacity="0.55"/>
    <circle cx="432" cy="140" r="8" fill="#F6D365" opacity="0.55"/>
    <!-- Solar Energy Panels -->
    <polygon points="525,75 568,58 585,68 542,84" fill="#1D4ED8" stroke="#E2E8F0" stroke-width="1.5"/>
  </g>
  <!-- Community Learning Circle Silhouettes -->
  <g transform="translate(260, 480)" fill="#FAF9F6">
    <circle cx="60" cy="10" r="10"/><path d="M44 46 C44 26 76 26 76 46 Z"/>
    <circle cx="120" cy="6" r="10"/><path d="M104 42 C104 22 136 22 136 42 Z"/>
    <circle cx="185" cy="4" r="11"/><path d="M167 42 C167 21 203 21 203 42 Z"/>
    <circle cx="250" cy="6" r="10"/><path d="M234 42 C234 22 266 22 266 42 Z"/>
    <circle cx="315" cy="10" r="10"/><path d="M299 46 C299 26 331 26 331 46 Z"/>
    <ellipse cx="188" cy="52" rx="145" ry="10" fill="#C59B27" opacity="0.85"/>
  </g>
</svg>
`);

const ART_GALLERY_DIALOGUE = svgDataUri(`
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 420" role="img" aria-label="Open Learning Circle Dialogue">
  <rect width="640" height="420" fill="#0B1D35"/>
  <circle cx="320" cy="210" r="150" fill="#132F54"/>
  <circle cx="320" cy="210" r="105" fill="#0F6B46" opacity="0.28" stroke="#C59B27" stroke-width="2" stroke-dasharray="8 6"/>
  <g fill="#FAF9F6">
    <circle cx="320" cy="96" r="16"/><rect x="298" y="118" width="44" height="32" rx="14"/>
    <circle cx="430" cy="175" r="16"/><rect x="408" y="197" width="44" height="32" rx="14"/>
    <circle cx="388" cy="300" r="16"/><rect x="366" y="322" width="44" height="32" rx="14"/>
    <circle cx="252" cy="300" r="16"/><rect x="230" y="322" width="44" height="32" rx="14"/>
    <circle cx="210" cy="175" r="16"/><rect x="188" y="197" width="44" height="32" rx="14"/>
  </g>
  <rect x="275" y="192" width="90" height="44" rx="8" fill="#C59B27"/>
  <line x1="292" y1="208" x2="348" y2="208" stroke="#0B1D35" stroke-width="4" stroke-linecap="round"/>
  <line x1="292" y1="220" x2="336" y2="220" stroke="#0B1D35" stroke-width="4" stroke-linecap="round"/>
</svg>
`);

const ART_GALLERY_CITIZENSHIP = svgDataUri(`
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 420" role="img" aria-label="Youth Citizenship and Literacy Workshop">
  <rect width="640" height="420" fill="#F4F1EA"/>
  <path d="M0 320 Q320 265 640 320 L640 420 L0 420 Z" fill="#0F6B46"/>
  <g transform="translate(150, 80)">
    <rect x="0" y="20" width="160" height="190" rx="10" fill="#FFFFFF" stroke="#CBD5E1" stroke-width="3"/>
    <rect x="170" y="20" width="160" height="190" rx="10" fill="#FFFFFF" stroke="#CBD5E1" stroke-width="3"/>
    <rect x="158" y="20" width="14" height="190" fill="#0B1D35"/>
    <line x1="28" y1="62" x2="132" y2="62" stroke="#0B1D35" stroke-width="6" stroke-linecap="round"/>
    <line x1="28" y1="92" x2="120" y2="92" stroke="#64748B" stroke-width="4" stroke-linecap="round"/>
    <line x1="28" y1="116" x2="128" y2="116" stroke="#64748B" stroke-width="4" stroke-linecap="round"/>
    <line x1="28" y1="140" x2="108" y2="140" stroke="#64748B" stroke-width="4" stroke-linecap="round"/>
    <circle cx="250" cy="95" r="36" fill="#C59B27" opacity="0.24"/>
    <path d="M234 95 L246 108 L268 82" fill="none" stroke="#0F6B46" stroke-width="6" stroke-linecap="round" stroke-linejoin="round"/>
    <line x1="200" y1="158" x2="300" y2="158" stroke="#64748B" stroke-width="4" stroke-linecap="round"/>
  </g>
</svg>
`);

const ART_GALLERY_BALOCHISTAN = svgDataUri(`
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 420" role="img" aria-label="Balochistan Heritage and Mountain Horizon">
  <defs>
    <linearGradient id="balSky" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#1E3A5F"/>
      <stop offset="100%" stop-color="#E6C78B"/>
    </linearGradient>
  </defs>
  <rect width="640" height="420" fill="url(#balSky)"/>
  <circle cx="500" cy="110" r="42" fill="#FFF7D6"/>
  <path d="M0 290 L95 190 L180 245 L295 140 L415 240 L535 170 L640 230 L640 350 L0 350 Z" fill="#475569"/>
  <path d="M0 325 L145 235 L260 285 L380 210 L495 275 L640 225 L640 370 L0 370 Z" fill="#1E293B"/>
  <rect y="340" width="640" height="80" fill="#0B1D35"/>
  <!-- Traditional Baloch Geometric Motif Border -->
  <g stroke="#C59B27" stroke-width="3" fill="none">
    <polygon points="40,380 65,358 90,380 65,402"/>
    <polygon points="120,380 145,358 170,380 145,402"/>
    <polygon points="200,380 225,358 250,380 225,402"/>
    <polygon points="280,380 305,358 330,380 305,402"/>
    <polygon points="360,380 385,358 410,380 385,402"/>
    <polygon points="440,380 465,358 490,380 465,402"/>
    <polygon points="520,380 545,358 570,380 545,402"/>
  </g>
</svg>
`);

const ART_GALLERY_ECO = svgDataUri(`
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 420" role="img" aria-label="Sustainable Living and Mud Architecture">
  <rect width="640" height="420" fill="#FAF6EE"/>
  <rect y="295" width="640" height="125" fill="#0F6B46"/>
  <g transform="translate(110, 120)">
    <rect x="40" y="90" width="340" height="95" rx="6" fill="#C9A87C"/>
    <path d="M90 90 Q150 20 210 90 Z" fill="#DFC39B"/>
    <path d="M210 90 Q270 20 330 90 Z" fill="#D5B68A"/>
    <path d="M132 185 L132 135 Q150 116 168 135 L168 185 Z" fill="#0B1D35"/>
    <path d="M252 185 L252 135 Q270 116 288 135 L288 185 Z" fill="#0B1D35"/>
    <!-- Wind Turbine -->
    <line x1="405" y1="20" x2="405" y2="180" stroke="#0B1D35" stroke-width="5"/>
    <circle cx="405" cy="20" r="6" fill="#C59B27"/>
    <path d="M405 20 L400 -24 L410 -24 Z" fill="#0B1D35"/>
    <path d="M405 20 L444 42 L438 50 Z" fill="#0B1D35"/>
    <path d="M405 20 L366 42 L372 50 Z" fill="#0B1D35"/>
  </g>
</svg>
`);

const ART_GALLERY_LEADERSHIP = svgDataUri(`
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 420" role="img" aria-label="Youth Community Leadership and Collaboration">
  <rect width="640" height="420" fill="#0F6B46"/>
  <circle cx="320" cy="210" r="185" fill="#137C52"/>
  <g transform="translate(145, 115)">
    <rect x="0" y="0" width="350" height="190" rx="14" fill="#FAF9F6"/>
    <rect x="24" y="24" width="120" height="16" rx="4" fill="#0B1D35"/>
    <rect x="24" y="54" width="210" height="10" rx="4" fill="#94A3B8"/>
    <rect x="24" y="74" width="175" height="10" rx="4" fill="#94A3B8"/>
    <g transform="translate(24, 112)">
      <circle cx="24" cy="24" r="22" fill="#0B1D35"/>
      <circle cx="84" cy="24" r="22" fill="#C59B27"/>
      <circle cx="144" cy="24" r="22" fill="#0F6B46"/>
      <line x1="46" y1="24" x2="62" y2="24" stroke="#CBD5E1" stroke-width="4"/>
      <line x1="106" y1="24" x2="122" y2="24" stroke="#CBD5E1" stroke-width="4"/>
    </g>
  </g>
</svg>
`);

/* ============================================================================
   MAIN HTML / CSS / BROWSER JS TEMPLATE
============================================================================ */

function renderWebsiteHtml(nonce) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>IDSP Quetta – Learning, Leadership &amp; Community Development</title>
  <meta name="description" content="Independent informational portal about the Institute for Development Studies and Practices (IDSP) in Quetta, Balochistan, Pakistan — open learning, youth leadership, and community development since 1998." />
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Fraunces:opsz,wght@9..144,500;9..144,600;9..144,700&family=JetBrains+Mono:wght@400;500&family=Noto+Nastaliq+Urdu:wght@400;600;700&family=Plus+Jakarta+Sans:wght@400;500;600;700&display=swap" rel="stylesheet" />
  <style>
    :root {
      --bg-canvas: #FAF9F6;
      --bg-surface: #FFFFFF;
      --bg-muted: #F1EFE9;
      --navy-950: #071324;
      --navy-900: #0B1D35;
      --navy-800: #153154;
      --emerald-700: #0F6B46;
      --emerald-800: #0A5235;
      --emerald-50: #ECF7F2;
      --gold-600: #B38A1B;
      --gold-500: #C59B27;
      --gold-100: #FBF4DF;
      --text-primary: #0B1D35;
      --text-secondary: #475569;
      --text-muted: #64748B;
      --border-hairline: #E2E0D8;
      --danger-700: #B91C1C;
      --danger-50: #FEF2F2;
      --radius-sm: 8px;
      --radius-md: 12px;
      --radius-lg: 18px;
      --shadow-card: 0 8px 28px rgba(11, 29, 53, 0.06);
      --transition: 180ms cubic-bezier(0.16, 1, 0.3, 1);
    }

    *, *::before, *::after {
      box-sizing: border-box;
    }

    html {
      scroll-behavior: smooth;
      font-size: 16px;
    }

    @media (prefers-reduced-motion: reduce) {
      html { scroll-behavior: auto; }
      *, *::before, *::after { transition: none !important; animation: none !important; }
    }

    body {
      margin: 0;
      background-color: var(--bg-canvas);
      color: var(--text-primary);
      font-family: 'Plus Jakarta Sans', system-ui, -apple-system, sans-serif;
      line-height: 1.65;
      -webkit-font-smoothing: antialiased;
    }

    .urdu {
      font-family: 'Noto Nastaliq Urdu', 'Plus Jakarta Sans', serif;
      direction: rtl;
      line-height: 2.1;
    }

    .font-display {
      font-family: 'Fraunces', Georgia, serif;
    }

    .font-mono {
      font-family: 'JetBrains Mono', monospace;
      font-variant-numeric: tabular-nums;
    }

    .container {
      width: 100%;
      max-width: 1200px;
      margin: 0 auto;
      padding: 0 24px;
    }

    /* Independent Disclaimer Strip */
    .notice-bar {
      background-color: var(--navy-950);
      color: #E2E8F0;
      font-size: 13px;
      padding: 9px 16px;
      text-align: center;
      border-bottom: 1px solid rgba(197, 155, 39, 0.3);
    }

    .notice-bar a {
      color: #F6D365;
      text-decoration: underline;
      text-underline-offset: 3px;
      font-weight: 600;
    }

    /* Header (Top Bar Contract: Brand | Nav Links | Primary CTA) */
    .site-header {
      position: sticky;
      top: 0;
      z-index: 40;
      background: rgba(250, 249, 246, 0.94);
      backdrop-filter: blur(10px);
      border-bottom: 1px solid var(--border-hairline);
    }

    .header-inner {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 24px;
      height: 70px;
    }

    .brand-link {
      display: inline-flex;
      align-items: center;
      gap: 10px;
      text-decoration: none;
      color: var(--navy-900);
      font-family: 'Fraunces', Georgia, serif;
      font-size: 20px;
      font-weight: 700;
      letter-spacing: -0.02em;
      white-space: nowrap;
      flex-shrink: 0;
    }

    .brand-emblem {
      width: 34px;
      height: 34px;
      border-radius: 8px;
      background: var(--navy-900);
      color: #F6D365;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      font-family: 'Fraunces', Georgia, serif;
      font-size: 15px;
      font-weight: 700;
      border: 1px solid rgba(197, 155, 39, 0.5);
    }

    .desktop-nav {
      display: flex;
      align-items: center;
      gap: 22px;
    }

    .nav-link {
      color: var(--text-secondary);
      text-decoration: none;
      font-size: 14px;
      font-weight: 500;
      white-space: nowrap;
      flex-shrink: 0;
      padding: 6px 2px;
      border-bottom: 2px solid transparent;
      transition: color var(--transition), border-color var(--transition);
    }

    .nav-link:hover, .nav-link:focus-visible {
      color: var(--navy-900);
      border-bottom-color: var(--emerald-700);
      outline: none;
    }

    .header-actions {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-shrink: 0;
    }

    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      font-family: inherit;
      font-size: 14px;
      font-weight: 600;
      line-height: 1;
      padding: 12px 22px;
      border-radius: var(--radius-sm);
      border: 1px solid transparent;
      cursor: pointer;
      text-decoration: none;
      white-space: nowrap;
      flex-shrink: 0;
      min-height: 42px;
      transition: background-color var(--transition), color var(--transition), border-color var(--transition), transform var(--transition);
    }

    .btn:focus-visible {
      outline: 3px solid rgba(15, 107, 70, 0.35);
      outline-offset: 2px;
    }

    .btn-primary {
      background-color: var(--emerald-700);
      color: #FFFFFF;
    }

    .btn-primary:hover {
      background-color: var(--emerald-800);
      transform: translateY(-1px);
    }

    .btn-secondary {
      background-color: var(--bg-surface);
      color: var(--navy-900);
      border-color: var(--border-hairline);
    }

    .btn-secondary:hover {
      background-color: var(--bg-muted);
      border-color: #CBD5E1;
    }

    .btn-navy {
      background-color: var(--navy-900);
      color: #FFFFFF;
    }

    .btn-navy:hover {
      background-color: var(--navy-800);
    }

    .btn-gold {
      background-color: var(--gold-500);
      color: var(--navy-950);
    }

    .btn-gold:hover {
      background-color: #D5AA30;
    }

    .mobile-menu-btn {
      display: none;
      background: transparent;
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-sm);
      padding: 8px 12px;
      color: var(--navy-900);
      font-weight: 600;
      font-size: 14px;
      cursor: pointer;
      min-height: 42px;
    }

    .mobile-drawer {
      display: none;
      background: var(--bg-surface);
      border-bottom: 1px solid var(--border-hairline);
      padding: 16px 24px 20px;
    }

    .mobile-drawer.open {
      display: flex;
      flex-direction: column;
      gap: 10px;
    }

    .mobile-drawer a, .mobile-drawer button {
      text-align: left;
      padding: 10px 4px;
      font-size: 15px;
      font-weight: 600;
      color: var(--navy-900);
      text-decoration: none;
      background: none;
      border: none;
      border-bottom: 1px solid var(--bg-muted);
      cursor: pointer;
      font-family: inherit;
    }

    @media (max-width: 980px) {
      .desktop-nav { display: none; }
      .mobile-menu-btn { display: inline-flex; align-items: center; gap: 6px; }
    }

    /* Hero Section */
    .hero {
      background: linear-gradient(135deg, #071324 0%, #0B1D35 55%, #123347 100%);
      color: #FFFFFF;
      padding: 64px 0 72px;
      position: relative;
      overflow: hidden;
    }

    .hero-grid {
      display: grid;
      grid-template-columns: 1.08fr 0.92fr;
      gap: 44px;
      align-items: center;
    }

    @media (max-width: 920px) {
      .hero-grid { grid-template-columns: 1fr; gap: 32px; }
      .hero { padding: 48px 0 56px; }
    }

    .hero-kicker {
      font-size: 13px;
      color: #F6D365;
      font-weight: 600;
      letter-spacing: 0.04em;
      margin-bottom: 14px;
    }

    .hero h1 {
      font-family: 'Fraunces', Georgia, serif;
      font-size: clamp(2.15rem, 3.8vw, 3.45rem);
      line-height: 1.12;
      margin: 0 0 18px;
      text-wrap: balance;
      letter-spacing: -0.02em;
      color: #FFFFFF;
    }

    .hero-urdu {
      font-size: 20px;
      color: #E6DFC8;
      margin: 0 0 18px;
    }

    .hero-lead {
      font-size: 17px;
      color: #CBD5E1;
      max-width: 60ch;
      margin: 0 0 28px;
      line-height: 1.7;
    }

    .hero-cta-row {
      display: flex;
      flex-wrap: wrap;
      gap: 12px;
      align-items: center;
      margin-bottom: 24px;
    }

    .hero-meta-strip {
      display: flex;
      flex-wrap: wrap;
      gap: 10px 16px;
      font-size: 13px;
      color: #CBD5E1;
      padding-top: 18px;
      border-top: 1px solid rgba(255, 255, 255, 0.14);
    }

    .hero-media-frame {
      background: #0F2744;
      border: 1px solid rgba(197, 155, 39, 0.32);
      border-radius: var(--radius-lg);
      overflow: hidden;
      box-shadow: 0 24px 48px rgba(0, 0, 0, 0.35);
    }

    .hero-media-frame img {
      display: block;
      width: 100%;
      aspect-ratio: 16 / 10;
      object-fit: cover;
    }

    .hero-media-caption {
      padding: 14px 18px;
      font-size: 12.5px;
      color: #CBD5E1;
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      border-top: 1px solid rgba(255, 255, 255, 0.1);
    }

    /* Operational Fact Strip */
    .fact-strip {
      background: var(--bg-surface);
      border-bottom: 1px solid var(--border-hairline);
      padding: 22px 0;
    }

    .fact-grid {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 20px;
    }

    @media (max-width: 820px) {
      .fact-grid { grid-template-columns: repeat(2, 1fr); }
    }

    @media (max-width: 480px) {
      .fact-grid { grid-template-columns: 1fr; }
    }

    .fact-item {
      padding-right: 12px;
    }

    .fact-label {
      font-size: 12px;
      color: var(--text-muted);
      font-weight: 600;
      margin-bottom: 4px;
    }

    .fact-value {
      font-size: 15px;
      font-weight: 700;
      color: var(--navy-900);
    }

    /* Sections */
    section.band {
      padding: 76px 0;
      border-bottom: 1px solid var(--border-hairline);
    }

    section.band.alt {
      background: var(--bg-surface);
    }

    .section-header {
      max-width: 720px;
      margin-bottom: 42px;
    }

    .section-kicker {
      font-size: 13px;
      font-weight: 700;
      color: var(--emerald-700);
      margin-bottom: 8px;
    }

    .section-title {
      font-family: 'Fraunces', Georgia, serif;
      font-size: clamp(1.75rem, 2.8vw, 2.5rem);
      line-height: 1.2;
      margin: 0 0 12px;
      text-wrap: balance;
      color: var(--navy-900);
    }

    .section-desc {
      font-size: 16px;
      color: var(--text-secondary);
      margin: 0;
      max-width: 65ch;
    }

    /* About Grid */
    .about-grid {
      display: grid;
      grid-template-columns: 1.15fr 0.85fr;
      gap: 36px;
      align-items: start;
    }

    @media (max-width: 860px) {
      .about-grid { grid-template-columns: 1fr; }
    }

    .prose-card {
      background: var(--bg-surface);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-md);
      padding: 32px;
      box-shadow: var(--shadow-card);
    }

    .prose-card p {
      margin: 0 0 16px;
      color: var(--text-secondary);
    }

    .prose-card p:last-child {
      margin-bottom: 0;
    }

    .urdu-callout {
      background: var(--navy-900);
      color: #F8FAFC;
      border-radius: var(--radius-md);
      padding: 28px;
      border: 1px solid rgba(197, 155, 39, 0.35);
    }

    .urdu-callout h3 {
      margin: 0 0 12px;
      color: #F6D365;
      font-size: 20px;
    }

    .urdu-callout p {
      margin: 0 0 14px;
      color: #E2E8F0;
      font-size: 16px;
    }

    .identity-note {
      margin-top: 18px;
      padding: 16px 20px;
      background: var(--gold-100);
      border: 1px solid rgba(179, 138, 27, 0.35);
      border-radius: var(--radius-sm);
      font-size: 14px;
      color: #5C4308;
    }

    /* Learning Model */
    .model-grid {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 22px;
    }

    @media (max-width: 900px) {
      .model-grid { grid-template-columns: repeat(2, 1fr); }
    }

    @media (max-width: 600px) {
      .model-grid { grid-template-columns: 1fr; }
    }

    .model-card {
      background: var(--bg-canvas);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-md);
      padding: 26px;
      transition: transform var(--transition), border-color var(--transition);
    }

    .model-card:hover {
      transform: translateY(-2px);
      border-color: var(--emerald-700);
    }

    .model-num {
      font-family: 'JetBrains Mono', monospace;
      font-size: 13px;
      font-weight: 600;
      color: var(--emerald-700);
      margin-bottom: 10px;
    }

    .model-card h3 {
      font-family: 'Fraunces', Georgia, serif;
      font-size: 20px;
      margin: 0 0 10px;
      color: var(--navy-900);
    }

    .model-card p {
      margin: 0;
      font-size: 14.5px;
      color: var(--text-secondary);
    }

    /* Courses */
    .courses-grid {
      display: grid;
      grid-template-columns: repeat(2, 1fr);
      gap: 28px;
    }

    @media (max-width: 820px) {
      .courses-grid { grid-template-columns: 1fr; }
    }

    .course-card {
      background: var(--bg-surface);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-lg);
      padding: 34px;
      box-shadow: var(--shadow-card);
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      transition: transform var(--transition), border-color var(--transition);
    }

    .course-card:hover {
      transform: translateY(-2px);
      border-color: var(--navy-800);
    }

    .course-meta {
      font-size: 13px;
      font-weight: 600;
      color: var(--emerald-700);
      margin-bottom: 10px;
    }

    .course-card h3 {
      font-family: 'Fraunces', Georgia, serif;
      font-size: 26px;
      margin: 0 0 12px;
      color: var(--navy-900);
    }

    .course-specs {
      display: grid;
      grid-template-columns: repeat(2, 1fr);
      gap: 14px;
      margin: 20px 0;
      padding: 16px 0;
      border-top: 1px solid var(--border-hairline);
      border-bottom: 1px solid var(--border-hairline);
    }

    .spec-label {
      font-size: 12px;
      color: var(--text-muted);
      font-weight: 600;
    }

    .spec-value {
      font-family: 'JetBrains Mono', monospace;
      font-size: 14px;
      font-weight: 600;
      color: var(--navy-900);
      margin-top: 2px;
    }

    .course-disclaimer {
      margin-top: 28px;
      padding: 18px 22px;
      background: var(--bg-surface);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-md);
      font-size: 14.5px;
      color: var(--navy-900);
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
    }

    /* Community & Gallery */
    .community-grid {
      display: grid;
      grid-template-columns: repeat(2, 1fr);
      gap: 24px;
      margin-bottom: 48px;
    }

    @media (max-width: 760px) {
      .community-grid { grid-template-columns: 1fr; }
    }

    .community-item {
      padding: 24px 28px;
      background: var(--bg-canvas);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-md);
    }

    .community-item h3 {
      margin: 0 0 8px;
      font-family: 'Fraunces', Georgia, serif;
      font-size: 20px;
      color: var(--navy-900);
    }

    .community-item p {
      margin: 0;
      color: var(--text-secondary);
      font-size: 15px;
    }

    .gallery-grid {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 22px;
    }

    @media (max-width: 900px) {
      .gallery-grid { grid-template-columns: repeat(2, 1fr); }
    }

    @media (max-width: 580px) {
      .gallery-grid { grid-template-columns: 1fr; }
    }

    .gallery-card {
      margin: 0;
      background: var(--bg-surface);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-md);
      overflow: hidden;
      transition: transform var(--transition);
    }

    .gallery-card:hover {
      transform: translateY(-2px);
    }

    .gallery-img-wrap {
      position: relative;
      background: var(--navy-900);
      aspect-ratio: 16 / 10.5;
      overflow: hidden;
    }

    .gallery-img-wrap img {
      width: 100%;
      height: 100%;
      object-fit: cover;
      display: block;
    }

    .img-fallback {
      display: none;
      width: 100%;
      height: 100%;
      align-items: center;
      justify-content: center;
      flex-direction: column;
      padding: 20px;
      text-align: center;
      color: #FFFFFF;
      background: linear-gradient(135deg, #0B1D35, #0F6B46);
      font-size: 14px;
      font-weight: 600;
    }

    .gallery-caption {
      padding: 16px 18px;
    }

    .gallery-caption h4 {
      margin: 0 0 4px;
      font-size: 15.5px;
      color: var(--navy-900);
    }

    .gallery-caption p {
      margin: 0;
      font-size: 13.5px;
      color: var(--text-secondary);
    }

    /* Registration Form */
    .apply-layout {
      display: grid;
      grid-template-columns: 0.9fr 1.1fr;
      gap: 40px;
      align-items: start;
    }

    @media (max-width: 900px) {
      .apply-layout { grid-template-columns: 1fr; }
    }

    .form-card {
      background: var(--bg-surface);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-lg);
      padding: 34px;
      box-shadow: var(--shadow-card);
    }

    .form-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 18px;
    }

    @media (max-width: 600px) {
      .form-grid { grid-template-columns: 1fr; }
    }

    .field-full {
      grid-column: 1 / -1;
    }

    .field label {
      display: block;
      font-size: 13.5px;
      font-weight: 600;
      color: var(--navy-900);
      margin-bottom: 6px;
    }

    .field input,
    .field select,
    .field textarea {
      width: 100%;
      padding: 11px 14px;
      font-family: inherit;
      font-size: 15px;
      color: var(--navy-900);
      background: var(--bg-canvas);
      border: 1px solid #CBD5E1;
      border-radius: var(--radius-sm);
      transition: border-color var(--transition), box-shadow var(--transition);
    }

    .field input:focus,
    .field select:focus,
    .field textarea:focus {
      outline: none;
      border-color: var(--emerald-700);
      box-shadow: 0 0 0 3px rgba(15, 107, 70, 0.16);
      background: #FFFFFF;
    }

    .field-error {
      font-size: 12.5px;
      color: var(--danger-700);
      margin-top: 5px;
      min-height: 18px;
    }

    .alert-box {
      padding: 14px 18px;
      border-radius: var(--radius-sm);
      font-size: 14.5px;
      margin-top: 18px;
      display: none;
      border: 1px solid transparent;
    }

    .alert-box.show {
      display: block;
    }

    .alert-success {
      background: var(--emerald-50);
      color: #064E3B;
      border-color: #A7F3D0;
    }

    .alert-error {
      background: var(--danger-50);
      color: #7F1D1D;
      border-color: #FECACA;
    }

    /* Contact & Footer */
    .contact-grid {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 24px;
    }

    @media (max-width: 800px) {
      .contact-grid { grid-template-columns: 1fr; }
    }

    .contact-card {
      background: var(--bg-canvas);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-md);
      padding: 24px;
    }

    .contact-card h3 {
      margin: 0 0 8px;
      font-size: 17px;
      color: var(--navy-900);
    }

    .contact-card p, .contact-card a {
      margin: 0;
      font-size: 14.5px;
      color: var(--text-secondary);
      text-decoration: none;
      word-break: break-word;
    }

    .contact-card a:hover {
      color: var(--emerald-700);
      text-decoration: underline;
    }

    .site-footer {
      background: var(--navy-950);
      color: #CBD5E1;
      padding: 48px 0 32px;
    }

    .footer-grid {
      display: grid;
      grid-template-columns: 1.4fr 1fr 1fr;
      gap: 32px;
      padding-bottom: 32px;
      border-bottom: 1px solid rgba(255, 255, 255, 0.12);
    }

    @media (max-width: 800px) {
      .footer-grid { grid-template-columns: 1fr; }
    }

    .footer-brand {
      font-family: 'Fraunces', Georgia, serif;
      font-size: 20px;
      color: #FFFFFF;
      margin: 0 0 10px;
    }

    .footer-links {
      list-style: none;
      padding: 0;
      margin: 0;
      display: flex;
      flex-direction: column;
      gap: 8px;
      font-size: 14px;
    }

    .footer-links a, .footer-links button {
      color: #CBD5E1;
      text-decoration: none;
      background: none;
      border: none;
      padding: 0;
      font: inherit;
      cursor: pointer;
      text-align: left;
    }

    .footer-links a:hover, .footer-links button:hover {
      color: #F6D365;
      text-decoration: underline;
    }

    .footer-bottom {
      padding-top: 22px;
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 12px;
      font-size: 13px;
      color: #94A3B8;
    }

    /* Admin Modal & Dashboard */
    .modal-backdrop {
      position: fixed;
      inset: 0;
      z-index: 60;
      background: rgba(7, 19, 36, 0.72);
      backdrop-filter: blur(4px);
      display: none;
      align-items: center;
      justify-content: center;
      padding: 20px;
      overflow-y: auto;
    }

    .modal-backdrop.open {
      display: flex;
    }

    .admin-shell {
      width: 100%;
      max-width: 1120px;
      max-height: 92vh;
      background: var(--bg-surface);
      border-radius: var(--radius-lg);
      border: 1px solid var(--border-hairline);
      box-shadow: 0 28px 70px rgba(0, 0, 0, 0.35);
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }

    .admin-topbar {
      background: var(--navy-900);
      color: #FFFFFF;
      padding: 18px 24px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
    }

    .admin-topbar h2 {
      margin: 0;
      font-family: 'Fraunces', Georgia, serif;
      font-size: 20px;
    }

    .admin-body {
      padding: 24px;
      overflow-y: auto;
      flex: 1;
    }

    .admin-login-box {
      max-width: 420px;
      margin: 24px auto;
      padding: 28px;
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-md);
      background: var(--bg-canvas);
    }

    .admin-stats {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 14px;
      margin-bottom: 20px;
    }

    @media (max-width: 720px) {
      .admin-stats { grid-template-columns: repeat(2, 1fr); }
    }

    .stat-box {
      background: var(--bg-canvas);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-sm);
      padding: 14px 16px;
    }

    .stat-box .label {
      font-size: 12px;
      color: var(--text-muted);
      font-weight: 600;
    }

    .stat-box .num {
      font-family: 'JetBrains Mono', monospace;
      font-size: 24px;
      font-weight: 700;
      color: var(--navy-900);
      margin-top: 2px;
    }

    .admin-toolbar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 18px;
    }

    .filter-tabs {
      display: inline-flex;
      gap: 4px;
      padding: 4px;
      background: var(--bg-muted);
      border-radius: var(--radius-sm);
    }

    .filter-tab {
      border: none;
      background: transparent;
      padding: 8px 14px;
      border-radius: 6px;
      font-family: inherit;
      font-size: 13px;
      font-weight: 600;
      color: var(--text-secondary);
      cursor: pointer;
      min-height: 36px;
    }

    .filter-tab.active {
      background: #FFFFFF;
      color: var(--navy-900);
      box-shadow: 0 1px 3px rgba(0, 0, 0, 0.08);
    }

    .search-input {
      min-width: 240px;
      flex: 1;
      max-width: 340px;
      padding: 9px 14px;
      border: 1px solid #CBD5E1;
      border-radius: var(--radius-sm);
      font-family: inherit;
      font-size: 14px;
    }

    .table-wrap {
      overflow-x: auto;
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-sm);
    }

    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 14px;
      text-align: left;
    }

    th {
      background: var(--bg-canvas);
      color: var(--text-muted);
      font-size: 12px;
      font-weight: 700;
      padding: 12px 14px;
      border-bottom: 1px solid var(--border-hairline);
      white-space: nowrap;
    }

    td {
      padding: 12px 14px;
      border-bottom: 1px solid var(--bg-muted);
      vertical-align: middle;
    }

    tr:last-child td {
      border-bottom: none;
    }

    .status-text {
      font-weight: 700;
      font-size: 13px;
    }

    .status-Pending { color: #92400E; }
    .status-Approved { color: #065F46; }
    .status-Rejected { color: #991B1B; }

    .row-actions {
      display: flex;
      gap: 6px;
      flex-wrap: nowrap;
    }

    .btn-xs {
      padding: 6px 10px;
      font-size: 12px;
      font-weight: 600;
      border-radius: 6px;
      border: 1px solid var(--border-hairline);
      background: #FFFFFF;
      color: var(--navy-900);
      cursor: pointer;
      font-family: inherit;
      white-space: nowrap;
    }

    .btn-xs:hover { background: var(--bg-muted); }
    .btn-xs.approve { border-color: #A7F3D0; background: #ECFDF5; color: #065F46; }
    .btn-xs.reject { border-color: #FECACA; background: #FEF2F2; color: #991B1B; }

    .detail-panel {
      margin-top: 20px;
      padding: 20px;
      background: var(--bg-canvas);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-md);
      display: none;
    }

    .detail-panel.open {
      display: block;
    }

    .detail-grid {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 14px;
      margin: 14px 0;
    }

    @media (max-width: 700px) {
      .detail-grid { grid-template-columns: 1fr; }
    }

    .hidden { display: none !important; }
  </style>
</head>
<body>
  <div class="notice-bar">
    Independent Informational Project about IDSP Quetta &middot; Not the official IDSP website. Visit the official site at
    <a href="https://idsp.org.pk/" target="_blank" rel="noopener noreferrer">idsp.org.pk</a>.
  </div>

  <header class="site-header">
    <div class="container header-inner">
      <a href="#home" class="brand-link" aria-label="IDSP Quetta Informational Portal Home">
        <span class="brand-emblem" aria-hidden="true">ID</span>
        <span>IDSP Quetta</span>
      </a>

      <nav class="desktop-nav" aria-label="Primary Navigation">
        <a href="#about" class="nav-link">About IDSP</a>
        <a href="#model" class="nav-link">Learning Model</a>
        <a href="#courses" class="nav-link">Courses</a>
        <a href="#gallery" class="nav-link">Community &amp; Gallery</a>
        <a href="#contact" class="nav-link">Contact</a>
        <a href="#admin" id="nav-admin-link" class="nav-link">Admin</a>
      </nav>

      <div class="header-actions">
        <a href="#apply" class="btn btn-primary">Apply Now</a>
        <button type="button" id="mobile-menu-toggle" class="mobile-menu-btn" aria-expanded="false" aria-controls="mobile-drawer">
          Menu
        </button>
      </div>
    </div>

    <div id="mobile-drawer" class="mobile-drawer" aria-label="Mobile Navigation">
      <a href="#home">Home</a>
      <a href="#about">About IDSP</a>
      <a href="#model">Our Learning Model</a>
      <a href="#courses">Courses</a>
      <a href="#community">Learning &amp; Community</a>
      <a href="#gallery">Gallery</a>
      <a href="#contact">Contact</a>
      <a href="#apply">Apply / Registration</a>
      <button type="button" id="mobile-admin-btn">Admin Portal</button>
    </div>
  </header>

  <main id="home">
    <!-- Hero -->
    <section class="hero">
      <div class="container hero-grid">
        <div>
          <div class="hero-kicker">Informational Concept &middot; Est. 1998 &middot; Quetta, Balochistan</div>
          <h1>IDSP Quetta &ndash; Learning, Leadership &amp; Community Development</h1>
          <p class="hero-urdu urdu" lang="ur">ادارہ برائے مطالعہ و عملی ترقی &mdash; کوئٹہ، بلوچستان</p>
          <p class="hero-lead">
            Exploring the Institute for Development Studies and Practices (IDSP), an independent open learning institution established in 1998 in Quetta, Balochistan. Its University of Community Development operates as a non-formal, non-degree-awarding space nurturing critical thinking, youth leadership, human rights awareness, and grassroots social change.
          </p>
          <div class="hero-cta-row">
            <a href="#apply" class="btn btn-gold">Register Interest</a>
            <a href="#courses" class="btn btn-secondary">Explore Courses</a>
          </div>
          <div class="hero-meta-strip">
            <span>Established 1998</span>
            <span aria-hidden="true">&middot;</span>
            <span>Non-Formal Open Learning</span>
            <span aria-hidden="true">&middot;</span>
            <span>Hanna Urak Road, Quetta</span>
            <span aria-hidden="true">&middot;</span>
            <span>Bilingual English &amp; Urdu Portal</span>
          </div>
        </div>

        <div class="hero-media-frame">
          <img
            src="${ART_HERO_CAMPUS}"
            alt="Illustration inspired by Quetta valley mountains, mud-brick arches, solar energy, and community learning circles"
            referrerpolicy="no-referrer"
            data-fallback="IDSP Quetta Open Learning Campus Concept"
          />
          <div class="img-fallback">IDSP Quetta Open Learning Campus Concept</div>
          <div class="hero-media-caption">
            <span>Illustrative Artwork &middot; Quetta Open Learning &amp; Sustainable Architecture</span>
            <span class="font-mono">30.2&deg;N 67.1&deg;E</span>
          </div>
        </div>
      </div>
    </section>

    <!-- Fact Strip -->
    <div class="fact-strip">
      <div class="container fact-grid">
        <div class="fact-item">
          <div class="fact-label">Institution</div>
          <div class="fact-value">Institute for Development Studies and Practices</div>
        </div>
        <div class="fact-item">
          <div class="fact-label">Founded</div>
          <div class="fact-value font-mono">1998 &middot; Quetta, Balochistan</div>
        </div>
        <div class="fact-item">
          <div class="fact-label">Academic Structure</div>
          <div class="fact-value">Non-Formal, Non-Degree-Awarding Open Learning</div>
        </div>
        <div class="fact-item">
          <div class="fact-label">Official Reference</div>
          <div class="fact-value"><a href="https://idsp.org.pk/" target="_blank" rel="noopener noreferrer" style="color: var(--emerald-700); text-decoration: none;">idsp.org.pk &rarr;</a></div>
        </div>
      </div>
    </div>

    <!-- About IDSP -->
    <section id="about" class="band">
      <div class="container">
        <div class="section-header">
          <div class="section-kicker">01. About IDSP</div>
          <h2 class="section-title">Open Learning Rooted in Balochistan&rsquo;s Communities</h2>
          <p class="section-desc">
            An introduction to the vision, social purpose, and educational philosophy of the Institute for Development Studies and Practices.
          </p>
        </div>

        <div class="about-grid">
          <div class="prose-card">
            <p>
              Founded in 1998 in Quetta, Balochistan, the <strong>Institute for Development Studies and Practices (IDSP)</strong> grew out of a commitment to expand meaningful learning opportunities for youth and communities often excluded from conventional academic pathways.
            </p>
            <p>
              Through its <strong>University of Community Development</strong>, IDSP functions as a non-formal, non-degree-awarding open learning institute. Rather than focusing on rote memorization or formal credentials, its learning spaces emphasize critical reflection, dialogue, human rights, community leadership, and practical engagement with real social challenges.
            </p>
            <p>
              Learners from diverse districts across Balochistan and Pakistan come together to study social development, deepen civic responsibility, and strengthen positive social change within their own towns and villages.
            </p>
            <div class="identity-note">
              <strong>Editorial Transparency:</strong> This site is an independent informational web concept created to present verified public facts about IDSP Quetta. The monogram emblem shown in the navigation bar is a simple typographic marker for this portal and is not the official IDSP logo.
            </div>
          </div>

          <div class="urdu-callout">
            <h3 class="urdu" lang="ur">آئی ڈی ایس پی کوئٹہ کا تعارف</h3>
            <p class="urdu" lang="ur">
              انسٹی ٹیوٹ فار ڈویلپمنٹ اسٹڈیز اینڈ پریکٹسز (IDSP) 1998 میں کوئٹہ، بلوچستان میں قائم ہوا۔ یہ ادارہ تعلیم، قیادت، تنقیدی فکر، انسانی حقوق، نوجوانوں کو بااختیار بنانے اور سماجی ترقی کے شعبوں میں کام کرتا ہے۔
            </p>
            <p class="urdu" lang="ur">
              اس کی یونیورسٹی آف کمیونٹی ڈویلپمنٹ ایک غیر رسمی، غیر ڈگری یافتہ اوپن لرننگ ادارہ ہے جو عملی سیکھنے اور مثبت سماجی تبدیلی کو فروغ دیتا ہے۔
            </p>
            <p style="font-size: 13.5px; color: #CBD5E1; margin-top: 14px; margin-bottom: 0;">
              For official publications, announcements, and institutional updates, please visit
              <a href="https://idsp.org.pk/" target="_blank" rel="noopener noreferrer" style="color: #F6D365;">idsp.org.pk</a>.
            </p>
          </div>
        </div>
      </div>
    </section>

    <!-- Our Learning Model -->
    <section id="model" class="band alt">
      <div class="container">
        <div class="section-header">
          <div class="section-kicker">02. Our Learning Model</div>
          <h2 class="section-title">Practice-Based Pedagogy &amp; Community Reflection</h2>
          <p class="section-desc">
            IDSP&rsquo;s open learning approach connects personal reflection with historical understanding, civic awareness, and ecological stewardship.
          </p>
        </div>

        <div class="model-grid">
          <article class="model-card">
            <div class="model-num">01. Critical Pedagogy</div>
            <h3>Coding &amp; Decoding Realities</h3>
            <p>
              Learners examine everyday community experiences through collaborative dialogue, questioning assumptions and analyzing social structures together.
            </p>
          </article>

          <article class="model-card">
            <div class="model-num">02. Self &amp; Society</div>
            <h3>Self-Growth, Class &amp; Gender</h3>
            <p>
              Structured reflection helps participants explore personal identity, dignity, equity, and the social dynamics shaping communities in Balochistan.
            </p>
          </article>

          <article class="model-card">
            <div class="model-num">03. Context &amp; History</div>
            <h3>Political Economy &amp; Regional History</h3>
            <p>
              Studying regional histories, economic realities, and civic movements equips young leaders to understand root causes behind local challenges.
            </p>
          </article>

          <article class="model-card">
            <div class="model-num">04. Media Literacy</div>
            <h3>Media &amp; Representation</h3>
            <p>
              Participants analyze how narratives are shaped in media and learn ethical storytelling and community communication skills.
            </p>
          </article>

          <article class="model-card">
            <div class="model-num">05. Ecological Living</div>
            <h3>Sustainable Campus Practices</h3>
            <p>
              Inspired by local mud-brick architecture, solar and wind energy, biogas, and organic farming, learning is integrated with sustainable living.
            </p>
          </article>

          <article class="model-card">
            <div class="model-num">06. Active Practice</div>
            <h3>Fieldwork &amp; Community Action</h3>
            <p>
              Theory is tested in real neighborhoods through literacy initiatives, dialogue circles, and youth-led community development projects.
            </p>
          </article>
        </div>
      </div>
    </section>

    <!-- Courses -->
    <section id="courses" class="band">
      <div class="container">
        <div class="section-header">
          <div class="section-kicker">03. Courses Overview</div>
          <h2 class="section-title">Core Learning Programs</h2>
          <p class="section-desc">
            Overview of the core courses documented on the official IDSP courses reference page
            (<a href="https://idsp.org.pk/courses/" target="_blank" rel="noopener noreferrer" style="color: var(--emerald-700); font-weight: 600;">idsp.org.pk/courses</a>).
          </p>
        </div>

        <div class="courses-grid">
          <article class="course-card">
            <div>
              <div class="course-meta">Program A &middot; Youth &amp; Adolescents</div>
              <h3>Transformative Citizenship Course</h3>
              <p style="color: var(--text-secondary); margin: 0;">
                Designed to build foundational literacy, independent thinking, and active civic responsibility among younger learners through participatory, practice-based open learning.
              </p>
              <div class="course-specs">
                <div>
                  <div class="spec-label">Duration</div>
                  <div class="spec-value">Two Years</div>
                </div>
                <div>
                  <div class="spec-label">Age Group</div>
                  <div class="spec-value">9 &ndash; 18 Years</div>
                </div>
              </div>
              <p style="font-size: 14.5px; color: var(--text-secondary); margin: 0 0 22px;">
                <strong>Primary Focus:</strong> Literacy, critical thinking, life skills, community awareness, and responsible citizenship.
              </p>
            </div>
            <div>
              <a href="#apply" class="btn btn-primary select-course-btn" data-course="Transformative Citizenship Course">
                Inquire / Register for This Course
              </a>
            </div>
          </article>

          <article class="course-card">
            <div>
              <div class="course-meta">Program B &middot; Young Adults &amp; Community Practitioners</div>
              <h3>Development Studies Course</h3>
              <p style="color: var(--text-secondary); margin: 0;">
                An intensive open learning program preparing young adults to understand social systems, organize constructively, and guide community-led development initiatives.
              </p>
              <div class="course-specs">
                <div>
                  <div class="spec-label">Duration</div>
                  <div class="spec-value">One Year</div>
                </div>
                <div>
                  <div class="spec-label">Age Group</div>
                  <div class="spec-value">18 &ndash; 35 Years</div>
                </div>
              </div>
              <p style="font-size: 14.5px; color: var(--text-secondary); margin: 0 0 22px;">
                <strong>Primary Focus:</strong> Leadership, development studies, social change, community work, and practical learning.
              </p>
            </div>
            <div>
              <a href="#apply" class="btn btn-navy select-course-btn" data-course="Development Studies Course">
                Inquire / Register for This Course
              </a>
            </div>
          </article>
        </div>

        <div class="course-disclaimer">
          <span>
            <strong>Important Notice:</strong> Please contact IDSP to confirm current course fees, scholarships, and admission availability.
          </span>
          <a href="https://idsp.org.pk/courses/" target="_blank" rel="noopener noreferrer" class="btn btn-secondary">
            Official IDSP Courses Page
          </a>
        </div>
      </div>
    </section>

    <!-- Learning & Community + Gallery -->
    <section id="community" class="band alt">
      <div class="container">
        <div class="section-header">
          <div class="section-kicker">04. Learning &amp; Community</div>
          <h2 class="section-title">Youth Empowerment &amp; Community Engagement</h2>
          <p class="section-desc">
            Alongside its core learning tracks, IDSP engages communities across Balochistan through health awareness, vocational capability building, and creative media.
          </p>
        </div>

        <div class="community-grid">
          <div class="community-item">
            <h3>Youth Leadership &amp; Peacebuilding</h3>
            <p>
              Encouraging constructive civic dialogue, non-violent community problem solving, and human rights awareness among young people across diverse districts.
            </p>
          </div>
          <div class="community-item">
            <h3>Community Health &amp; Livelihood Initiatives</h3>
            <p>
              Supporting maternal and child health awareness alongside practical vocational and technical skills that strengthen household resilience.
            </p>
          </div>
          <div class="community-item">
            <h3>Creative Storytelling &amp; Film for Change</h3>
            <p>
              Enabling youth to document local heritage, environmental challenges, and social realities through ethical documentary and community media.
            </p>
          </div>
          <div class="community-item">
            <h3>Collaborative Study Spaces</h3>
            <p>
              Integrating library resources, shared residential study environments, and organic campus life so learning remains accessible and grounded.
            </p>
          </div>
        </div>

        <div id="gallery" style="padding-top: 16px;">
          <div class="section-header" style="margin-bottom: 28px;">
            <div class="section-kicker">05. Visual Gallery</div>
            <h2 class="section-title" style="font-size: clamp(1.5rem, 2.3vw, 2rem);">Themes &amp; Cultural Visuals</h2>
            <p class="section-desc">
              Original illustrative visuals depicting Quetta&rsquo;s mountain landscape, sustainable campus concepts, and collaborative community learning.
            </p>
          </div>

          <div class="gallery-grid">
            <figure class="gallery-card">
              <div class="gallery-img-wrap">
                <img src="${ART_GALLERY_DIALOGUE}" alt="Open learning dialogue circle illustration" referrerpolicy="no-referrer" />
                <div class="img-fallback">Open Learning Dialogue Circle</div>
              </div>
              <figcaption class="gallery-caption">
                <h4>Group Discussions &amp; Dialogue</h4>
                <p>Participatory circles where learners analyze real community issues together.</p>
              </figcaption>
            </figure>

            <figure class="gallery-card">
              <div class="gallery-img-wrap">
                <img src="${ART_GALLERY_CITIZENSHIP}" alt="Literacy and transformative citizenship study illustration" referrerpolicy="no-referrer" />
                <div class="img-fallback">Literacy &amp; Citizenship</div>
              </div>
              <figcaption class="gallery-caption">
                <h4>Literacy &amp; Critical Thinking</h4>
                <p>Building reading, writing, and analytical skills for ages 9&ndash;18.</p>
              </figcaption>
            </figure>

            <figure class="gallery-card">
              <div class="gallery-img-wrap">
                <img src="${ART_GALLERY_BALOCHISTAN}" alt="Balochistan mountains and traditional geometric motifs illustration" referrerpolicy="no-referrer" />
                <div class="img-fallback">Balochistan Landscape &amp; Heritage</div>
              </div>
              <figcaption class="gallery-caption">
                <h4>Balochistan Heritage &amp; Horizon</h4>
                <p>Rooted in the cultural dignity and mountain valleys surrounding Quetta.</p>
              </figcaption>
            </figure>

            <figure class="gallery-card">
              <div class="gallery-img-wrap">
                <img src="${ART_GALLERY_ECO}" alt="Mud-brick domes and renewable wind energy illustration" referrerpolicy="no-referrer" />
                <div class="img-fallback">Sustainable Mud Architecture</div>
              </div>
              <figcaption class="gallery-caption">
                <h4>Eco-Friendly Campus Living</h4>
                <p>Indigenous mud structures paired with clean wind and solar energy.</p>
              </figcaption>
            </figure>

            <figure class="gallery-card">
              <div class="gallery-img-wrap">
                <img src="${ART_GALLERY_LEADERSHIP}" alt="Youth leadership and community project planning illustration" referrerpolicy="no-referrer" />
                <div class="img-fallback">Youth Community Leadership</div>
              </div>
              <figcaption class="gallery-caption">
                <h4>Youth Leadership Networks</h4>
                <p>Connecting aspiring community organizers across districts in Pakistan.</p>
              </figcaption>
            </figure>

            <figure class="gallery-card">
              <div class="gallery-img-wrap">
                <img src="${ART_HERO_CAMPUS}" alt="Quetta open learning campus panorama illustration" referrerpolicy="no-referrer" />
                <div class="img-fallback">Quetta Open Learning Campus</div>
              </div>
              <figcaption class="gallery-caption">
                <h4>Hanna Urak Valley Campus Concept</h4>
                <p>A peaceful environment dedicated to open inquiry and social development.</p>
              </figcaption>
            </figure>
          </div>
        </div>
      </div>
    </section>

    <!-- Registration Form -->
    <section id="apply" class="band">
      <div class="container apply-layout">
        <div>
          <div class="section-kicker">06. Apply / Registration</div>
          <h2 class="section-title">Submit an Informational Inquiry &amp; Registration</h2>
          <p class="section-desc" style="margin-bottom: 18px;">
            Interested learners and community members can submit their details below to record an informational registration inquiry in this portal&rsquo;s database.
          </p>
          <div class="prose-card" style="padding: 24px;">
            <p style="font-size: 14.5px; margin-bottom: 12px;">
              <strong>Please Note:</strong> Submitting this form records your interest in this informational portal&rsquo;s database for review by the portal administrator.
            </p>
            <p style="font-size: 14.5px; margin-bottom: 0;">
              Please contact IDSP directly at <a href="mailto:info@idsp.org.pk" style="color: var(--emerald-700); font-weight: 600;">info@idsp.org.pk</a> or via <a href="https://idsp.org.pk/" target="_blank" rel="noopener noreferrer" style="color: var(--emerald-700); font-weight: 600;">idsp.org.pk</a> to confirm current course fees, scholarships, and official admission availability.
            </p>
          </div>
        </div>

        <div class="form-card">
          <form id="registration-form" novalidate>
            <div class="form-grid">
              <div class="field field-full">
                <label for="full_name">Full Name *</label>
                <input type="text" id="full_name" name="full_name" placeholder="e.g. Ayesha Baloch" maxlength="120" required />
                <div class="field-error" id="err-full_name"></div>
              </div>

              <div class="field">
                <label for="phone">Phone Number *</label>
                <input type="tel" id="phone" name="phone" placeholder="e.g. +92 300 1234567" maxlength="40" required />
                <div class="field-error" id="err-phone"></div>
              </div>

              <div class="field">
                <label for="email">Email Address *</label>
                <input type="email" id="email" name="email" placeholder="e.g. learner@example.com" maxlength="160" required />
                <div class="field-error" id="err-email"></div>
              </div>

              <div class="field">
                <label for="age">Age *</label>
                <input type="number" id="age" name="age" min="8" max="90" placeholder="e.g. 19" required />
                <div class="field-error" id="err-age"></div>
              </div>

              <div class="field">
                <label for="city">City / District *</label>
                <input type="text" id="city" name="city" placeholder="e.g. Quetta, Turbat, Khuzdar" maxlength="100" required />
                <div class="field-error" id="err-city"></div>
              </div>

              <div class="field field-full">
                <label for="course">Course Selection *</label>
                <select id="course" name="course" required>
                  <option value="">Select a course...</option>
                  <option value="Transformative Citizenship Course">Transformative Citizenship Course (Two years &middot; Ages 9&ndash;18)</option>
                  <option value="Development Studies Course">Development Studies Course (One year &middot; Ages 18&ndash;35)</option>
                </select>
                <div class="field-error" id="err-course"></div>
              </div>

              <div class="field field-full">
                <label for="introduction">Short Introduction *</label>
                <textarea id="introduction" name="introduction" rows="4" maxlength="1500" placeholder="Share your educational background, community interests, and why you wish to learn about IDSP programs (minimum 15 characters)." required></textarea>
                <div class="field-error" id="err-introduction"></div>
              </div>
            </div>

            <div style="margin-top: 10px; display: flex; align-items: center; justify-content: space-between; gap: 16px; flex-wrap: wrap;">
              <button type="submit" id="submit-app-btn" class="btn btn-primary">
                Submit Application
              </button>
              <span style="font-size: 12.5px; color: var(--text-muted);">All fields are required.</span>
            </div>

            <div id="form-feedback" class="alert-box" role="status" aria-live="polite"></div>
          </form>
        </div>
      </div>
    </section>

    <!-- Contact -->
    <section id="contact" class="band alt">
      <div class="container">
        <div class="section-header">
          <div class="section-kicker">07. Contact &amp; Official Reference</div>
          <h2 class="section-title">Connect with IDSP Quetta</h2>
          <p class="section-desc">
            Publicly listed institutional reference details for direct official verification. Please contact IDSP to confirm current course fees, scholarships, and admission availability.
          </p>
        </div>

        <div class="contact-grid">
          <div class="contact-card">
            <h3>Campus Location</h3>
            <p>IDSP University of Community Development Campus, near Hanna Urak Road, Quetta, Balochistan, Pakistan.</p>
          </div>
          <div class="contact-card">
            <h3>Official Website &amp; Courses</h3>
            <p><a href="https://idsp.org.pk/" target="_blank" rel="noopener noreferrer">https://idsp.org.pk/</a></p>
            <p style="margin-top: 6px;"><a href="https://idsp.org.pk/courses/" target="_blank" rel="noopener noreferrer">https://idsp.org.pk/courses/</a></p>
          </div>
          <div class="contact-card">
            <h3>Official Contact</h3>
            <p>Email: <a href="mailto:info@idsp.org.pk">info@idsp.org.pk</a></p>
            <p style="margin-top: 6px;">Telephone: +92-81-2308064 / 2308065</p>
          </div>
        </div>
      </div>
    </section>
  </main>

  <footer class="site-footer">
    <div class="container">
      <div class="footer-grid">
        <div>
          <div class="footer-brand">IDSP Quetta &ndash; Informational Portal</div>
          <p style="font-size: 14px; color: #94A3B8; max-width: 48ch; margin: 0;">
            An independent educational information concept dedicated to sharing verified public knowledge about the Institute for Development Studies and Practices (Est. 1998) in Quetta, Balochistan.
          </p>
        </div>
        <div>
          <h4 style="margin: 0 0 12px; color: #FFFFFF; font-size: 14px;">Explore</h4>
          <ul class="footer-links">
            <li><a href="#about">About IDSP</a></li>
            <li><a href="#model">Our Learning Model</a></li>
            <li><a href="#courses">Courses</a></li>
            <li><a href="#gallery">Community &amp; Gallery</a></li>
            <li><a href="#apply">Apply / Registration</a></li>
          </ul>
        </div>
        <div>
          <h4 style="margin: 0 0 12px; color: #FFFFFF; font-size: 14px;">Official Links &amp; Portal</h4>
          <ul class="footer-links">
            <li><a href="https://idsp.org.pk/" target="_blank" rel="noopener noreferrer">Official IDSP Website</a></li>
            <li><a href="https://idsp.org.pk/courses/" target="_blank" rel="noopener noreferrer">Official IDSP Courses</a></li>
            <li><button type="button" id="footer-admin-btn">Admin Dashboard Login</button></li>
          </ul>
        </div>
      </div>
      <div class="footer-bottom">
        <span>Independent Informational Website Concept &middot; Not affiliated with or representing official IDSP administration.</span>
        <span>Quetta, Balochistan, Pakistan</span>
      </div>
    </div>
  </footer>

  <!-- Protected Admin Modal -->
  <div id="admin-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="admin-modal-title">
    <div class="admin-shell">
      <div class="admin-topbar">
        <div>
          <h2 id="admin-modal-title">Portal Admin Dashboard</h2>
          <div style="font-size: 12.5px; color: #CBD5E1;">Review registration inquiries stored in Cloudflare D1</div>
        </div>
        <div style="display: flex; gap: 10px; align-items: center;">
          <button type="button" id="admin-logout-btn" class="btn btn-secondary hidden" style="min-height: 36px; padding: 8px 14px;">Logout</button>
          <button type="button" id="admin-close-btn" class="btn btn-gold" style="min-height: 36px; padding: 8px 14px;">Close</button>
        </div>
      </div>

      <div class="admin-body">
        <!-- Login View -->
        <div id="admin-login-view" class="admin-login-box">
          <h3 style="margin: 0 0 8px; font-family: 'Fraunces', Georgia, serif; font-size: 22px; color: var(--navy-900);">Administrator Sign In</h3>
          <p style="margin: 0 0 18px; font-size: 14px; color: var(--text-secondary);">
            Enter the Worker administrator password configured via <code>ADMIN_PASSWORD</code>.
          </p>
          <form id="admin-login-form">
            <div class="field">
              <label for="admin-password">Administrator Password</label>
              <input type="password" id="admin-password" autocomplete="current-password" required />
            </div>
            <div id="admin-login-error" class="alert-box alert-error" style="margin-top: 12px;"></div>
            <div style="margin-top: 16px;">
              <button type="submit" id="admin-login-submit" class="btn btn-primary" style="width: 100%;">
                Sign In to Dashboard
              </button>
            </div>
          </form>
        </div>

        <!-- Dashboard View -->
        <div id="admin-dashboard-view" class="hidden">
          <div class="admin-stats">
            <div class="stat-box">
              <div class="label">Total Applications</div>
              <div class="num" id="stat-total">0</div>
            </div>
            <div class="stat-box">
              <div class="label">Pending Review</div>
              <div class="num" id="stat-pending" style="color: #92400E;">0</div>
            </div>
            <div class="stat-box">
              <div class="label">Approved</div>
              <div class="num" id="stat-approved" style="color: #065F46;">0</div>
            </div>
            <div class="stat-box">
              <div class="label">Rejected</div>
              <div class="num" id="stat-rejected" style="color: #991B1B;">0</div>
            </div>
          </div>

          <div class="admin-toolbar">
            <div class="filter-tabs" role="tablist" aria-label="Filter applications by status">
              <button type="button" class="filter-tab active" data-status="All">All</button>
              <button type="button" class="filter-tab" data-status="Pending">Pending</button>
              <button type="button" class="filter-tab" data-status="Approved">Approved</button>
              <button type="button" class="filter-tab" data-status="Rejected">Rejected</button>
            </div>

            <div style="display: flex; gap: 8px; flex: 1; justify-content: flex-end; min-width: 240px;">
              <input type="search" id="admin-search" class="search-input" placeholder="Search name, email, city, course..." aria-label="Search applications" />
              <button type="button" id="admin-refresh-btn" class="btn btn-secondary" style="min-height: 38px; padding: 8px 14px;">Refresh</button>
            </div>
          </div>

          <div id="admin-feedback" class="alert-box" style="margin-bottom: 14px;"></div>

          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Applicant</th>
                  <th>Course</th>
                  <th>Age</th>
                  <th>City / District</th>
                  <th>Status</th>
                  <th>Submitted</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody id="admin-table-body">
                <tr><td colspan="8" style="text-align: center; color: var(--text-muted); padding: 28px;">Loading applications...</td></tr>
              </tbody>
            </table>
          </div>

          <div id="admin-detail-panel" class="detail-panel" aria-live="polite">
            <div style="display: flex; justify-content: space-between; align-items: start; gap: 12px; flex-wrap: wrap;">
              <div>
                <div style="font-size: 12px; font-weight: 700; color: var(--emerald-700);">Applicant Details</div>
                <h3 id="detail-name" style="margin: 4px 0 0; font-family: 'Fraunces', Georgia, serif; font-size: 22px; color: var(--navy-900);"></h3>
              </div>
              <button type="button" id="detail-close-btn" class="btn-xs">Close Details</button>
            </div>
            <div class="detail-grid">
              <div><div class="spec-label">Email</div><div id="detail-email" style="font-weight: 600;"></div></div>
              <div><div class="spec-label">Phone</div><div id="detail-phone" class="font-mono" style="font-weight: 600;"></div></div>
              <div><div class="spec-label">Submitted At</div><div id="detail-date" class="font-mono"></div></div>
              <div><div class="spec-label">Course</div><div id="detail-course" style="font-weight: 600;"></div></div>
              <div><div class="spec-label">Age / City</div><div id="detail-age-city"></div></div>
              <div><div class="spec-label">Current Status</div><div id="detail-status" class="status-text"></div></div>
            </div>
            <div>
              <div class="spec-label">Short Introduction</div>
              <p id="detail-intro" style="margin: 6px 0 16px; color: var(--text-secondary); white-space: pre-wrap;"></p>
            </div>
            <div style="display: flex; gap: 10px; flex-wrap: wrap;">
              <button type="button" id="detail-approve-btn" class="btn btn-primary" style="min-height: 38px; padding: 8px 16px;">Approve Application</button>
              <button type="button" id="detail-reject-btn" class="btn btn-secondary" style="min-height: 38px; padding: 8px 16px; color: #991B1B; border-color: #FECACA;">Reject Application</button>
            </div>
          </div>
        </div>
      </div>
    </div>
  </div>

  <script nonce="${nonce}">
    (function () {
      "use strict";

      /* Image Fallback Resilience */
      var imgs = document.querySelectorAll("img");
      for (var i = 0; i < imgs.length; i++) {
        imgs[i].addEventListener("error", function () {
          this.style.display = "none";
          var fallback = this.nextElementSibling;
          if (fallback && fallback.classList.contains("img-fallback")) {
            fallback.style.display = "flex";
          }
        });
      }

      /* Mobile Navigation Drawer */
      var mobileToggle = document.getElementById("mobile-menu-toggle");
      var mobileDrawer = document.getElementById("mobile-drawer");
      if (mobileToggle && mobileDrawer) {
        mobileToggle.addEventListener("click", function () {
          var isOpen = mobileDrawer.classList.toggle("open");
          mobileToggle.setAttribute("aria-expanded", isOpen ? "true" : "false");
        });
        var drawerLinks = mobileDrawer.querySelectorAll("a");
        for (var j = 0; j < drawerLinks.length; j++) {
          drawerLinks[j].addEventListener("click", function () {
            mobileDrawer.classList.remove("open");
            mobileToggle.setAttribute("aria-expanded", "false");
          });
        }
      }

      /* Preselect Course from Course Cards */
      var courseButtons = document.querySelectorAll(".select-course-btn");
      var courseSelect = document.getElementById("course");
      for (var k = 0; k < courseButtons.length; k++) {
        courseButtons[k].addEventListener("click", function () {
          var chosen = this.getAttribute("data-course");
          if (courseSelect && chosen) {
            courseSelect.value = chosen;
          }
        });
      }

      /* Registration Form Validation & Submission */
      var regForm = document.getElementById("registration-form");
      var submitBtn = document.getElementById("submit-app-btn");
      var formFeedback = document.getElementById("form-feedback");

      function setFieldError(fieldId, msg) {
        var el = document.getElementById("err-" + fieldId);
        if (el) el.textContent = msg || "";
      }

      function clearFieldErrors() {
        var keys = ["full_name", "phone", "email", "age", "city", "course", "introduction"];
        for (var idx = 0; idx < keys.length; idx++) {
          setFieldError(keys[idx], "");
        }
      }

      function showFormFeedback(type, message) {
        formFeedback.className = "alert-box show " + (type === "success" ? "alert-success" : "alert-error");
        formFeedback.textContent = message;
      }

      if (regForm) {
        regForm.addEventListener("submit", function (e) {
          e.preventDefault();
          clearFieldErrors();
          formFeedback.className = "alert-box";
          formFeedback.textContent = "";

          var fullName = document.getElementById("full_name").value.trim();
          var phone = document.getElementById("phone").value.trim();
          var email = document.getElementById("email").value.trim();
          var ageRaw = document.getElementById("age").value.trim();
          var city = document.getElementById("city").value.trim();
          var course = document.getElementById("course").value.trim();
          var introduction = document.getElementById("introduction").value.trim();

          var valid = true;
          if (fullName.length < 2 || fullName.length > 120) {
            setFieldError("full_name", "Enter your full name (2 to 120 characters).");
            valid = false;
          }
          if (!/^[+\\d][\\d\\s\\-().]{6,24}$/.test(phone)) {
            setFieldError("phone", "Enter a valid phone number (7 to 25 characters).");
            valid = false;
          }
          if (!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]{2,}$/.test(email)) {
            setFieldError("email", "Enter a valid email address.");
            valid = false;
          }
          var ageNum = Number(ageRaw);
          if (!ageRaw || !Number.isInteger(ageNum) || ageNum < 8 || ageNum > 90) {
            setFieldError("age", "Enter a valid whole age between 8 and 90.");
            valid = false;
          }
          if (city.length < 2 || city.length > 100) {
            setFieldError("city", "Enter your city or district.");
            valid = false;
          }
          if (!course) {
            setFieldError("course", "Please select a course.");
            valid = false;
          }
          if (introduction.length < 15 || introduction.length > 1500) {
            setFieldError("introduction", "Write at least 15 characters introducing yourself.");
            valid = false;
          }

          if (!valid) {
            showFormFeedback("error", "Please correct the highlighted fields before submitting.");
            return;
          }

          submitBtn.disabled = true;
          submitBtn.textContent = "Submitting...";

          fetch("/api/applications", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              full_name: fullName,
              phone: phone,
              email: email,
              age: ageNum,
              course: course,
              city: city,
              introduction: introduction
            })
          })
            .then(function (res) {
              return res.json().then(function (data) {
                return { ok: res.ok, status: res.status, data: data };
              });
            })
            .then(function (result) {
              if (result.ok && result.data && result.data.ok) {
                var refText = result.data.id ? " Reference ID: #" + result.data.id + "." : "";
                showFormFeedback("success", (result.data.message || "Application saved.") + refText);
                regForm.reset();
              } else {
                var errMsg = (result.data && result.data.error) || "Submission failed. Please try again.";
                showFormFeedback("error", errMsg);
              }
            })
            .catch(function () {
              showFormFeedback("error", "Network or server error while saving your application.");
            })
            .finally(function () {
              submitBtn.disabled = false;
              submitBtn.textContent = "Submit Application";
            });
        });
      }

      /* Admin Modal & Dashboard Logic */
      var adminModal = document.getElementById("admin-modal");
      var navAdminLink = document.getElementById("nav-admin-link");
      var mobileAdminBtn = document.getElementById("mobile-admin-btn");
      var footerAdminBtn = document.getElementById("footer-admin-btn");
      var adminCloseBtn = document.getElementById("admin-close-btn");
      var adminLogoutBtn = document.getElementById("admin-logout-btn");

      var adminLoginView = document.getElementById("admin-login-view");
      var adminDashboardView = document.getElementById("admin-dashboard-view");
      var adminLoginForm = document.getElementById("admin-login-form");
      var adminPasswordInput = document.getElementById("admin-password");
      var adminLoginError = document.getElementById("admin-login-error");
      var adminLoginSubmit = document.getElementById("admin-login-submit");

      var adminTableBody = document.getElementById("admin-table-body");
      var adminSearch = document.getElementById("admin-search");
      var adminRefreshBtn = document.getElementById("admin-refresh-btn");
      var adminFeedback = document.getElementById("admin-feedback");
      var filterTabs = document.querySelectorAll(".filter-tab");

      var detailPanel = document.getElementById("admin-detail-panel");
      var detailCloseBtn = document.getElementById("detail-close-btn");
      var detailApproveBtn = document.getElementById("detail-approve-btn");
      var detailRejectBtn = document.getElementById("detail-reject-btn");

      var currentStatusFilter = "All";
      var currentSearchQuery = "";
      var loadedApplications = [];
      var selectedAppId = null;

      function openAdminModal(e) {
        if (e) e.preventDefault();
        if (mobileDrawer) mobileDrawer.classList.remove("open");
        adminModal.classList.add("open");
        checkSessionAndLoad();
      }

      function closeAdminModal() {
        adminModal.classList.remove("open");
      }

      if (navAdminLink) navAdminLink.addEventListener("click", openAdminModal);
      if (mobileAdminBtn) mobileAdminBtn.addEventListener("click", openAdminModal);
      if (footerAdminBtn) footerAdminBtn.addEventListener("click", openAdminModal);
      if (adminCloseBtn) adminCloseBtn.addEventListener("click", closeAdminModal);

      adminModal.addEventListener("click", function (e) {
        if (e.target === adminModal) closeAdminModal();
      });

      function showLoggedOutState() {
        adminLoginView.classList.remove("hidden");
        adminDashboardView.classList.add("hidden");
        adminLogoutBtn.classList.add("hidden");
        detailPanel.classList.remove("open");
      }

      function showLoggedInState() {
        adminLoginView.classList.add("hidden");
        adminDashboardView.classList.remove("hidden");
        adminLogoutBtn.classList.remove("hidden");
      }

      function setAdminFeedback(type, message) {
        if (!message) {
          adminFeedback.className = "alert-box";
          adminFeedback.textContent = "";
          return;
        }
        adminFeedback.className = "alert-box show " + (type === "success" ? "alert-success" : "alert-error");
        adminFeedback.textContent = message;
      }

      function checkSessionAndLoad() {
        setAdminFeedback("", "");
        adminLoginError.className = "alert-box alert-error";
        adminLoginError.textContent = "";

        var query = "?status=" + encodeURIComponent(currentStatusFilter) + "&q=" + encodeURIComponent(currentSearchQuery);
        fetch("/api/admin/applications" + query, {
          method: "GET",
          credentials: "same-origin"
        })
          .then(function (res) {
            return res.json().then(function (data) {
              return { ok: res.ok, status: res.status, data: data };
            });
          })
          .then(function (result) {
            if (result.status === 401) {
              showLoggedOutState();
              return;
            }
            if (!result.ok || !result.data || !result.data.ok) {
              showLoggedInState();
              setAdminFeedback("error", (result.data && result.data.error) || "Could not load applications.");
              renderTable([]);
              return;
            }
            showLoggedInState();
            updateStats(result.data.counts);
            loadedApplications = result.data.applications || [];
            renderTable(loadedApplications);
          })
          .catch(function () {
            setAdminFeedback("error", "Failed to communicate with the server.");
          });
      }

      function updateStats(counts) {
        var c = counts || {};
        document.getElementById("stat-total").textContent = String(c.total || 0);
        document.getElementById("stat-pending").textContent = String(c.pending || 0);
        document.getElementById("stat-approved").textContent = String(c.approved || 0);
        document.getElementById("stat-rejected").textContent = String(c.rejected || 0);
      }

      function formatDate(isoStr) {
        if (!isoStr) return "-";
        var normalized = isoStr.indexOf("T") === -1 ? isoStr.replace(" ", "T") + "Z" : isoStr;
        var dt = new Date(normalized);
        if (isNaN(dt.getTime())) return isoStr;
        return dt.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
      }

      function renderTable(apps) {
        while (adminTableBody.firstChild) {
          adminTableBody.removeChild(adminTableBody.firstChild);
        }

        if (!apps || apps.length === 0) {
          var emptyRow = document.createElement("tr");
          var emptyCell = document.createElement("td");
          emptyCell.colSpan = 8;
          emptyCell.style.textAlign = "center";
          emptyCell.style.padding = "28px";
          emptyCell.style.color = "var(--text-muted)";
          emptyCell.textContent = "No matching applications found.";
          emptyRow.appendChild(emptyCell);
          adminTableBody.appendChild(emptyRow);
          return;
        }

        for (var i = 0; i < apps.length; i++) {
          var app = apps[i];
          var tr = document.createElement("tr");

          var tdId = document.createElement("td");
          tdId.className = "font-mono";
          tdId.textContent = "#" + app.id;
          tr.appendChild(tdId);

          var tdName = document.createElement("td");
          var nameStrong = document.createElement("div");
          nameStrong.style.fontWeight = "600";
          nameStrong.textContent = app.full_name;
          var emailSub = document.createElement("div");
          emailSub.style.fontSize = "12.5px";
          emailSub.style.color = "var(--text-muted)";
          emailSub.textContent = app.email;
          tdName.appendChild(nameStrong);
          tdName.appendChild(emailSub);
          tr.appendChild(tdName);

          var tdCourse = document.createElement("td");
          tdCourse.textContent = app.course || "-";
          tr.appendChild(tdCourse);

          var tdAge = document.createElement("td");
          tdAge.className = "font-mono";
          tdAge.textContent = app.age !== null && app.age !== undefined ? String(app.age) : "-";
          tr.appendChild(tdAge);

          var tdCity = document.createElement("td");
          tdCity.textContent = app.city || "-";
          tr.appendChild(tdCity);

          var tdStatus = document.createElement("td");
          var statusSpan = document.createElement("span");
          statusSpan.className = "status-text status-" + (app.status || "Pending");
          statusSpan.textContent = app.status || "Pending";
          tdStatus.appendChild(statusSpan);
          tr.appendChild(tdStatus);

          var tdDate = document.createElement("td");
          tdDate.className = "font-mono";
          tdDate.style.fontSize = "12.5px";
          tdDate.textContent = formatDate(app.created_at);
          tr.appendChild(tdDate);

          var tdActions = document.createElement("td");
          var actionWrap = document.createElement("div");
          actionWrap.className = "row-actions";

          var viewBtn = document.createElement("button");
          viewBtn.type = "button";
          viewBtn.className = "btn-xs";
          viewBtn.textContent = "View";
          viewBtn.addEventListener("click", (function (record) {
            return function () { openDetailPanel(record); };
          })(app));
          actionWrap.appendChild(viewBtn);

          if (app.status !== "Approved") {
            var approveBtn = document.createElement("button");
            approveBtn.type = "button";
            approveBtn.className = "btn-xs approve";
            approveBtn.textContent = "Approve";
            approveBtn.addEventListener("click", (function (id) {
              return function () { updateApplicationStatus(id, "Approved"); };
            })(app.id));
            actionWrap.appendChild(approveBtn);
          }

          if (app.status !== "Rejected") {
            var rejectBtn = document.createElement("button");
            rejectBtn.type = "button";
            rejectBtn.className = "btn-xs reject";
            rejectBtn.textContent = "Reject";
            rejectBtn.addEventListener("click", (function (id) {
              return function () { updateApplicationStatus(id, "Rejected"); };
            })(app.id));
            actionWrap.appendChild(rejectBtn);
          }

          tdActions.appendChild(actionWrap);
          tr.appendChild(tdActions);
          adminTableBody.appendChild(tr);
        }
      }

      function openDetailPanel(app) {
        selectedAppId = app.id;
        document.getElementById("detail-name").textContent = app.full_name + " (#" + app.id + ")";
        document.getElementById("detail-email").textContent = app.email;
        document.getElementById("detail-phone").textContent = app.phone;
        document.getElementById("detail-date").textContent = app.created_at || "-";
        document.getElementById("detail-course").textContent = app.course || "-";
        document.getElementById("detail-age-city").textContent = "Age " + (app.age || "-") + " · " + (app.city || "-");

        var stEl = document.getElementById("detail-status");
        stEl.className = "status-text status-" + (app.status || "Pending");
        stEl.textContent = app.status || "Pending";

        document.getElementById("detail-intro").textContent = app.introduction || "";
        detailPanel.classList.add("open");
      }

      if (detailCloseBtn) {
        detailCloseBtn.addEventListener("click", function () {
          detailPanel.classList.remove("open");
          selectedAppId = null;
        });
      }

      if (detailApproveBtn) {
        detailApproveBtn.addEventListener("click", function () {
          if (selectedAppId) updateApplicationStatus(selectedAppId, "Approved");
        });
      }

      if (detailRejectBtn) {
        detailRejectBtn.addEventListener("click", function () {
          if (selectedAppId) updateApplicationStatus(selectedAppId, "Rejected");
        });
      }

      function updateApplicationStatus(id, newStatus) {
        setAdminFeedback("", "");
        fetch("/api/admin/applications/" + encodeURIComponent(String(id)), {
          method: "PATCH",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ status: newStatus })
        })
          .then(function (res) {
            return res.json().then(function (data) {
              return { ok: res.ok, status: res.status, data: data };
            });
          })
          .then(function (result) {
            if (result.status === 401) {
              showLoggedOutState();
              return;
            }
            if (!result.ok || !result.data || !result.data.ok) {
              setAdminFeedback("error", (result.data && result.data.error) || "Could not update status.");
              return;
            }
            setAdminFeedback("success", result.data.message || "Updated status.");
            if (selectedAppId === id && result.data.application) {
              openDetailPanel(result.data.application);
            }
            checkSessionAndLoad();
          })
          .catch(function () {
            setAdminFeedback("error", "Network error while updating application status.");
          });
      }

      if (adminLoginForm) {
        adminLoginForm.addEventListener("submit", function (e) {
          e.preventDefault();
          adminLoginError.className = "alert-box alert-error";
          adminLoginError.textContent = "";

          var password = adminPasswordInput.value;
          if (!password) {
            adminLoginError.classList.add("show");
            adminLoginError.textContent = "Please enter the administrator password.";
            return;
          }

          adminLoginSubmit.disabled = true;
          adminLoginSubmit.textContent = "Verifying...";

          fetch("/api/admin/login", {
            method: "POST",
            credentials: "same-origin",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ password: password })
          })
            .then(function (res) {
              return res.json().then(function (data) {
                return { ok: res.ok, status: res.status, data: data };
              });
            })
            .then(function (result) {
              if (!result.ok || !result.data || !result.data.ok) {
                adminLoginError.classList.add("show");
                adminLoginError.textContent = (result.data && result.data.error) || "Sign in failed.";
                return;
              }
              adminPasswordInput.value = "";
              checkSessionAndLoad();
            })
            .catch(function () {
              adminLoginError.classList.add("show");
              adminLoginError.textContent = "Network error while signing in.";
            })
            .finally(function () {
              adminLoginSubmit.disabled = false;
              adminLoginSubmit.textContent = "Sign In to Dashboard";
            });
        });
      }

      if (adminLogoutBtn) {
        adminLogoutBtn.addEventListener("click", function () {
          fetch("/api/admin/logout", {
            method: "POST",
            credentials: "same-origin"
          }).finally(function () {
            showLoggedOutState();
          });
        });
      }

      for (var t = 0; t < filterTabs.length; t++) {
        filterTabs[t].addEventListener("click", function () {
          for (var x = 0; x < filterTabs.length; x++) {
            filterTabs[x].classList.remove("active");
          }
          this.classList.add("active");
          currentStatusFilter = this.getAttribute("data-status") || "All";
          checkSessionAndLoad();
        });
      }

      var searchTimer = null;
      if (adminSearch) {
        adminSearch.addEventListener("input", function () {
          var val = this.value.trim();
          if (searchTimer) clearTimeout(searchTimer);
          searchTimer = setTimeout(function () {
            currentSearchQuery = val;
            checkSessionAndLoad();
          }, 220);
        });
      }

      if (adminRefreshBtn) {
        adminRefreshBtn.addEventListener("click", function () {
          checkSessionAndLoad();
        });
      }
    })();
  </script>
</body>
</html>`;
}
