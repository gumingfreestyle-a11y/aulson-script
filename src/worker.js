
const SESSION_DAYS = 14;
const ITERATIONS = 310000;
const FRONTEND = "https://aulson-script-github.gumingfreestyle.workers.dev";

const enc = new TextEncoder();

const corsHeaders = {
  "Access-Control-Allow-Origin": FRONTEND,
  "Access-Control-Allow-Credentials": "true",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
  "Vary": "Origin"
};

const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...corsHeaders,
      ...headers
    }
  });

const b64 = bytes =>
  btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");

const randomId = (n = 24) =>
  b64(crypto.getRandomValues(new Uint8Array(n)));

async function sha(text) {
  return b64(await crypto.subtle.digest("SHA-256", enc.encode(text)));
}

async function passwordHash(password, salt) {
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt: enc.encode(salt),
    iterations: ITERATIONS,
    hash: "SHA-256"
  }, key, 256);

  return b64(bits);
}

function cookieToken(req) {
  const raw = req.headers.get("Cookie") || "";
  const match = raw.match(/(?:^|;\s*)aulson_session=([^;]+)/);

  try {
    return match ? decodeURIComponent(match[1]) : "";
  } catch {
    return "";
  }
}

function cookie(value, maxAge) {
  return `aulson_session=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=${maxAge}`;
}

function validOrigin(req) {
  const origin = req.headers.get("Origin");
  return !origin || origin === FRONTEND;
}

async function body(req) {
  try {
    return await req.json();
  } catch {
    return null;
  }
}

function cleanName(value) {
  return typeof value === "string" ? value.trim() : "";
}

async function currentUser(req, env) {
  const token = cookieToken(req);
  if (!token) return null;

  const hash = await sha(token);

  const row = await env.DB.prepare(`
    SELECT u.id, u.username, u.role, s.expires_at
    FROM sessions s
    JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ?
  `).bind(hash).first();

  if (!row || row.expires_at < Date.now()) return null;

  return row;
}

async function requireAdmin(req, env) {
  const user = await currentUser(req, env);
  return user && user.role === "admin" ? user : null;
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const p = url.pathname;

    if (!p.startsWith("/api/")) {
      return env.ASSETS
        ? env.ASSETS.fetch(req)
        : new Response("AULSON API is running.");
    }

    if (!validOrigin(req)) {
      return json({ error: "Origin ไม่ถูกต้อง" }, 403);
    }

    if (req.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: corsHeaders
      });
    }

    try {
      // REGISTER
      if (p === "/api/register" && req.method === "POST") {
        const b = await body(req);
        const username = cleanName(b?.username);
        const password = typeof b?.password === "string" ? b.password : "";

        if (!/^[\p{L}\p{N}_-]{3,24}$/u.test(username)) {
          return json({ error: "ชื่อผู้ใช้ต้องยาว 3–24 ตัว และใช้ตัวอักษร ตัวเลข _ หรือ -" }, 400);
        }

        if (password.length < 10 || password.length > 128) {
          return json({ error: "รหัสผ่านต้องมี 10–128 ตัวอักษร" }, 400);
        }

        const key = username.toLocaleLowerCase("en-US");

        const exists = await env.DB.prepare(
          "SELECT id FROM users WHERE username_key = ?"
        ).bind(key).first();

        if (exists) {
          return json({ error: "ชื่อนี้ถูกใช้แล้ว" }, 409);
        }

        const id = randomId(16);
        const salt = randomId(16);
        const hash = await passwordHash(password, salt);
        const now = Date.now();

        await env.DB.prepare(`
          INSERT INTO users
          (id, username, username_key, password_hash, password_salt, role, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?)
        `).bind(id, username, key, hash, salt, "member", now).run();

        const token = randomId(32);
        const tokenHash = await sha(token);
        const exp = now + SESSION_DAYS * 86400000;

        await env.DB.prepare(`
          INSERT INTO sessions
          (token_hash, user_id, expires_at, created_at)
          VALUES (?, ?, ?, ?)
        `).bind(tokenHash, id, exp, now).run();

        return json(
          { ok: true, user: { username, role: "member" } },
          201,
          { "Set-Cookie": cookie(token, SESSION_DAYS * 86400) }
        );
      }

      // LOGIN
      if (p === "/api/login" && req.method === "POST") {
        const b = await body(req);
        const username = cleanName(b?.username);
        const password = typeof b?.password === "string" ? b.password : "";

        const row = await env.DB.prepare(
          "SELECT * FROM users WHERE username_key = ?"
        ).bind(username.toLocaleLowerCase("en-US")).first();

        if (!row || await passwordHash(password, row.password_salt) !== row.password_hash) {
          return json({ error: "ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง" }, 401);
        }

        const token = randomId(32);
        const now = Date.now();

        await env.DB.prepare(`
          INSERT INTO sessions
          (token_hash, user_id, expires_at, created_at)
          VALUES (?, ?, ?, ?)
        `).bind(
          await sha(token),
          row.id,
          now + SESSION_DAYS * 86400000,
          now
        ).run();

        return json(
          { ok: true, user: { username: row.username, role: row.role } },
          200,
          { "Set-Cookie": cookie(token, SESSION_DAYS * 86400) }
        );
      }

      // LOGOUT
      if (p === "/api/logout" && req.method === "POST") {
        const token = cookieToken(req);

        if (token) {
          await env.DB.prepare(
            "DELETE FROM sessions WHERE token_hash = ?"
          ).bind(await sha(token)).run();
        }

        return json(
          { ok: true },
          200,
          { "Set-Cookie": cookie("", 0) }
        );
      }

      // CURRENT USER
      if (p === "/api/me" && req.method === "GET") {
        const user = await currentUser(req, env);

        return user
          ? json({ user: { username: user.username, role: user.role } })
          : json({ user: null });
      }

      // PUBLIC CONFIG
      if (p === "/api/config" && req.method === "GET") {
        return json({
          adminUsername: env.ADMIN_USERNAME || ""
        });
      }

      // CLAIM ADMIN
      if (p === "/api/admin/claim" && req.method === "POST") {
        const user = await currentUser(req, env);

        if (!user) {
          return json({ error: "กรุณาเข้าสู่ระบบก่อน" }, 401);
        }

        const b = await body(req);

        if (!env.ADMIN_SETUP_KEY || !env.ADMIN_USERNAME) {
          return json({ error: "ยังไม่ได้ตั้งค่าผู้ดูแลระบบ" }, 503);
        }

        if (
          user.username.toLocaleLowerCase("en-US") !==
            env.ADMIN_USERNAME.toLocaleLowerCase("en-US") ||
          typeof b?.setupKey !== "string" ||
          b.setupKey !== env.ADMIN_SETUP_KEY
        ) {
          return json({ error: "ข้อมูลยืนยันแอดมินไม่ถูกต้อง" }, 403);
        }

        const admins = await env.DB.prepare(
          "SELECT COUNT(*) AS n FROM users WHERE role = 'admin'"
        ).first();

        if (admins.n > 0 && user.role !== "admin") {
          return json({ error: "ระบบมีผู้ดูแลแล้ว ไม่สามารถใช้รหัสเริ่มต้นซ้ำได้" }, 409);
        }

        await env.DB.prepare(
          "UPDATE users SET role = 'admin' WHERE id = ?"
        ).bind(user.id).run();

        return json({ ok: true, message: "เปิดสิทธิ์แอดมินแล้ว" });
      }

      // PUBLIC CATEGORIES
      if (p === "/api/categories" && req.method === "GET") {
        const result = await env.DB.prepare(`
          SELECT id, name, cover_url
          FROM categories
          ORDER BY created_at
        `).all();

        return json({ categories: result.results });
      }

      // PUBLIC SCRIPT LIST (NO CODE)
      if (p === "/api/scripts" && req.method === "GET") {
        const result = await env.DB.prepare(`
          SELECT s.id, s.name, s.description, s.version,
                 s.author, c.name AS game
          FROM scripts s
          JOIN categories c ON c.id = s.category_id
          ORDER BY s.created_at DESC
        `).all();

        return json({ scripts: result.results });
      }

      // SCRIPT CODE (LOGIN REQUIRED)
      const codeMatch = p.match(/^\/api\/scripts\/([^/]+)\/code$/);

      if (codeMatch && req.method === "GET") {
        const user = await currentUser(req, env);

        if (!user) {
          return json({ error: "กรุณาเข้าสู่ระบบก่อนรับสคริปต์" }, 401);
        }

        const script = await env.DB.prepare(
          "SELECT id, name, code FROM scripts WHERE id = ?"
        ).bind(codeMatch[1]).first();

        if (!script) {
          return json({ error: "ไม่พบสคริปต์" }, 404);
        }

        return json({
          id: script.id,
          name: script.name,
          code: script.code
        });
      }

      // ADMIN ROUTES
      if (p.startsWith("/api/admin/")) {
        const admin = await requireAdmin(req, env);

        if (!admin) {
          return json({ error: "ต้องใช้บัญชีแอดมิน" }, 403);
        }

        // CREATE CATEGORY
        if (p === "/api/admin/categories" && req.method === "POST") {
          const b = await body(req);
          const name = cleanName(b?.name);
          const cover = cleanName(b?.coverUrl);

          if (!name || name.length > 50 || cover.length > 1000) {
            return json({ error: "ข้อมูลหมวดหมู่ไม่ถูกต้อง" }, 400);
          }

          const id = randomId(12);

          await env.DB.prepare(`
            INSERT INTO categories (id, name, cover_url, created_at)
            VALUES (?, ?, ?, ?)
          `).bind(id, name, cover, Date.now()).run();

          return json({ ok: true, id });
        }

        const cat = p.match(/^\/api\/admin\/categories\/([^/]+)$/);

        // UPDATE CATEGORY
        if (cat && req.method === "PUT") {
          const b = await body(req);
          const name = cleanName(b?.name);
          const cover = cleanName(b?.coverUrl);

          if (!name || name.length > 50 || cover.length > 1000) {
            return json({ error: "ข้อมูลหมวดหมู่ไม่ถูกต้อง" }, 400);
          }

          await env.DB.prepare(`
            UPDATE categories SET name = ?, cover_url = ? WHERE id = ?
          `).bind(name, cover, cat[1]).run();

          return json({ ok: true });
        }

        // DELETE CATEGORY
        if (cat && req.method === "DELETE") {
          await env.DB.prepare(
            "DELETE FROM categories WHERE id = ?"
          ).bind(cat[1]).run();

          return json({ ok: true });
        }

        // CREATE SCRIPT
        if (p === "/api/admin/scripts" && req.method === "POST") {
          const b = await body(req);

          if (!b || !b.categoryId || !cleanName(b.name)) {
            return json({ error: "กรอกชื่อและหมวดหมู่ก่อน" }, 400);
          }

          const id = randomId(12);
          const now = Date.now();

          await env.DB.prepare(`
            INSERT INTO scripts
            (id, category_id, name, description, version, author, code, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
          `).bind(
            id,
            b.categoryId,
            cleanName(b.name),
            cleanName(b.description),
            cleanName(b.version) || "1.0.0",
            cleanName(b.author) || "AULSON",
            typeof b.code === "string" ? b.code : "",
            now,
            now
          ).run();

          return json({ ok: true, id });
        }

        const sc = p.match(/^\/api\/admin\/scripts\/([^/]+)$/);

        // UPDATE SCRIPT
        if (sc && req.method === "PUT") {
          const b = await body(req);

          if (!b || !b.categoryId || !cleanName(b.name)) {
            return json({ error: "ข้อมูลสคริปต์ไม่ถูกต้อง" }, 400);
          }

          await env.DB.prepare(`
            UPDATE scripts
            SET category_id = ?, name = ?, description = ?,
                version = ?, author = ?, code = ?, updated_at = ?
            WHERE id = ?
          `).bind(
            b.categoryId,
            cleanName(b.name),
            cleanName(b.description),
            cleanName(b.version) || "1.0.0",
            cleanName(b.author) || "AULSON",
            typeof b.code === "string" ? b.code : "",
            Date.now(),
            sc[1]
          ).run();

          return json({ ok: true });
        }

        // DELETE SCRIPT
        if (sc && req.method === "DELETE") {
          await env.DB.prepare(
            "DELETE FROM scripts WHERE id = ?"
          ).bind(sc[1]).run();

          return json({ ok: true });
        }
      }

      return json({ error: "ไม่พบ API" }, 404);

    } catch (error) {
      return json({ error: "เกิดข้อผิดพลาดของเซิร์ฟเวอร์" }, 500);
    }
  }
};
