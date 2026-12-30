// Healthy lifestyle API: accounts (email + password) and per-user storage.
const http = require('http');
const crypto = require('crypto');
const { Pool } = require('pg');

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.PGSSL ? { rejectUnauthorized: false } : undefined,
  max: 5
});
// A dropped idle connection must not stop the server.
pool.on('error', (e) => console.error('db connection', e.message));

const ORIGINS = (process.env.ALLOWED_ORIGIN || '*').split(',').map((s) => s.trim().replace(/\/$/, ''));
const SESSION_DAYS = 90;
const MAX_KEYS = 3000;
const MAX_VALUE = 100000;
const MAX_BODY = 2000000;

async function init() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      salt TEXT NOT NULL,
      hash TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE TABLE IF NOT EXISTS kv (
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      k TEXT NOT NULL,
      v TEXT NOT NULL,
      PRIMARY KEY (user_id, k)
    );
    ALTER TABLE users ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT now();
    ALTER TABLE kv ADD COLUMN IF NOT EXISTS t BIGINT NOT NULL DEFAULT 0;
    CREATE TABLE IF NOT EXISTS resets (
      user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      hash TEXT NOT NULL,
      tries INTEGER NOT NULL DEFAULT 0,
      expires_at TIMESTAMPTZ NOT NULL
    );
    CREATE INDEX IF NOT EXISTS sessions_user ON sessions (user_id);
  `);
  await pool.query(`DELETE FROM sessions WHERE created_at < now() - interval '${SESSION_DAYS} days'`);
}

function hashPassword(password, salt) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, 64, (err, key) => (err ? reject(err) : resolve(key.toString('hex'))));
  });
}
async function passwordMatches(user, password) {
  // Unknown emails do the same work, so timing does not reveal who has an account.
  const hash = await hashPassword(password, user ? user.salt : 'none');
  return !!user && crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(user.hash, 'hex'));
}
// Only a fingerprint of the session token is stored.
function fingerprint(token) { return crypto.createHash('sha256').update(token).digest('hex'); }

function fail(status, error) { const e = new Error(error); e.status = status; return e; }

function send(req, res, status, body) {
  if (res.headersSent || res.destroyed) return;
  const origin = req.headers.origin;
  const headers = {
    'Access-Control-Allow-Origin': ORIGINS.includes('*') ? '*' : ORIGINS.includes(origin) ? origin : ORIGINS[0],
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Methods': 'GET, PUT, POST, OPTIONS',
    'Access-Control-Max-Age': '86400',
    'Cache-Control': 'no-store',
    Vary: 'Origin'
  };
  if (status === 204) { res.writeHead(204, headers); return res.end(); }
  headers['Content-Type'] = 'application/json; charset=utf-8';
  res.writeHead(status, headers);
  res.end(JSON.stringify(body));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const parts = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY) { reject(fail(413, 'too_large')); req.resume(); return; }
      parts.push(chunk);
    });
    req.on('end', () => {
      try {
        const o = size ? JSON.parse(Buffer.concat(parts).toString('utf8')) : {};
        if (!o || typeof o !== 'object' || Array.isArray(o)) throw new Error();
        resolve(o);
      } catch (e) { reject(fail(400, 'bad_json')); }
    });
    req.on('error', reject);
  });
}

// Limits repeated attempts, by address and by email.
const tries = new Map();
function limit(key, max, minutes) {
  const now = Date.now();
  const e = tries.get(key);
  if (!e || e.until < now) { tries.set(key, { n: 1, until: now + minutes * 60000 }); return; }
  if (++e.n > max) throw fail(429, 'too_many');
}
setInterval(() => { const now = Date.now(); for (const [k, e] of tries) if (e.until < now) tries.delete(k); }, 60000).unref();
function address(req) {
  return String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
}

function tokenOf(req) {
  const h = req.headers.authorization || '';
  return h.startsWith('Bearer ') ? h.slice(7) : '';
}
async function requireUser(req) {
  const token = tokenOf(req);
  if (token) {
    const r = await pool.query(
      `SELECT user_id FROM sessions WHERE token = $1 AND created_at > now() - interval '${SESSION_DAYS} days'`, [fingerprint(token)]);
    if (r.rows[0]) return r.rows[0].user_id;
  }
  throw fail(401, 'unauthorized');
}
async function newSession(userId) {
  const token = crypto.randomBytes(32).toString('hex');
  await pool.query('INSERT INTO sessions (token, user_id) VALUES ($1, $2)', [fingerprint(token), userId]);
  return token;
}
async function credentials(req) {
  const body = await readBody(req);
  const email = String(body.email || '').trim().toLowerCase();
  const password = String(body.password || '');
  if (password.length > 200) throw fail(400, 'weak_password');
  return { email, password, invite: fingerprint(String(body.invite || '').trim().toUpperCase()) };
}

// Sends through a mail service's web API: Render's free plan blocks normal mail ports.
const MAIL_FROM = process.env.MAIL_FROM || '';
const mailOn = !!(MAIL_FROM && (process.env.BREVO_API_KEY || process.env.RESEND_API_KEY));
async function sendCode(to, code) {
  const subject = 'كود تغيير كلمة السر: ' + code;
  const text = 'كودك لتغيير كلمة السر في برنامج نمط حياة: ' + code + '\n\nالكود صالح 15 دقيقة. إذا ما طلبته أنت، تجاهل الرسالة وكلمة السر بتضل زي ما هي.';
  const html = '<div dir="rtl" style="font-family:Tahoma,Arial,sans-serif;max-width:440px;margin:auto;padding:24px;color:#1c2a26"><h2 style="margin:0 0 12px">نمط حياة</h2><p>كودك لتغيير كلمة السر:</p><p dir="ltr" style="font-size:34px;font-weight:bold;letter-spacing:8px;text-align:center;background:#e3f1ec;border-radius:14px;padding:16px;margin:16px 0">' + code +
    '</p><p>الكود صالح 15 دقيقة. إذا ما طلبته أنت، تجاهل الرسالة وكلمة السر بتضل زي ما هي.</p></div>';
  const brevo = process.env.BREVO_API_KEY;
  const r = await fetch(process.env.MAIL_URL || (brevo ? 'https://api.brevo.com/v3/smtp/email' : 'https://api.resend.com/emails'), {
    method: 'POST',
    headers: Object.assign({ 'Content-Type': 'application/json' }, brevo ? { 'api-key': brevo } : { Authorization: 'Bearer ' + process.env.RESEND_API_KEY }),
    body: JSON.stringify(brevo
      ? { sender: { name: 'نمط حياة', email: MAIL_FROM }, to: [{ email: to }], subject, textContent: text, htmlContent: html }
      : { from: 'نمط حياة <' + MAIL_FROM + '>', to: [to], subject, text, html }),
    signal: AbortSignal.timeout(15000)
  });
  if (!r.ok) throw new Error('mail ' + r.status + ' ' + (await r.text()).slice(0, 200));
}

// When set, only people who were given this code can open an account.
const INVITE = (process.env.SIGNUP_CODE || '').trim().toUpperCase();

const routes = {
  'GET /': async () => ({ ok: true, mail: mailOn, invite: !!INVITE }),

  'POST /api/signup': async (req) => {
    limit('signup ' + address(req), 10, 60);
    const { email, password, invite } = await credentials(req);
    if (INVITE && invite !== fingerprint(INVITE)) throw fail(403, 'bad_invite');
    if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw fail(400, 'invalid_email');
    if (password.length < 8) throw fail(400, 'weak_password');
    const salt = crypto.randomBytes(16).toString('hex');
    const hash = await hashPassword(password, salt);
    const r = await pool.query(
      'INSERT INTO users (email, salt, hash) VALUES ($1, $2, $3) ON CONFLICT (email) DO NOTHING RETURNING id', [email, salt, hash]);
    if (!r.rows[0]) throw fail(409, 'email_taken');
    return { token: await newSession(r.rows[0].id), email };
  },

  'POST /api/login': async (req) => {
    limit('login ' + address(req), 30, 15);
    const { email, password } = await credentials(req);
    limit('email ' + email, 10, 15);
    const r = await pool.query('SELECT id, salt, hash FROM users WHERE email = $1', [email]);
    if (!(await passwordMatches(r.rows[0], password))) throw fail(401, 'invalid_credentials');
    tries.delete('email ' + email);
    return { token: await newSession(r.rows[0].id), email };
  },

  // Emails a 6-digit code. The answer is the same whether or not the email has an account.
  'POST /api/forgot': async (req) => {
    if (!mailOn) throw fail(503, 'mail_off');
    limit('forgot ' + address(req), 10, 60);
    const { email } = await credentials(req);
    limit('code ' + email, 3, 15);
    (async () => {
      const u = (await pool.query('SELECT id, salt FROM users WHERE email = $1', [email])).rows[0];
      if (!u) return;
      const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
      await pool.query(
        `INSERT INTO resets (user_id, hash, tries, expires_at) VALUES ($1, $2, 0, now() + interval '15 minutes')
         ON CONFLICT (user_id) DO UPDATE SET hash = EXCLUDED.hash, tries = 0, expires_at = EXCLUDED.expires_at`, [u.id, await hashPassword(code, u.salt)]);
      await sendCode(email, code);
    })().catch((e) => console.error('reset mail failed:', e.message));
    return { ok: true };
  },

  // Five tries per code. A new password signs out every other device.
  'POST /api/reset': async (req) => {
    limit('reset ' + address(req), 20, 15);
    const body = await readBody(req);
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');
    if (password.length < 8 || password.length > 200) throw fail(400, 'weak_password');
    const u = (await pool.query('SELECT id, salt FROM users WHERE email = $1', [email])).rows[0];
    const r = u && (await pool.query(
      'UPDATE resets SET tries = tries + 1 WHERE user_id = $1 AND tries < 5 AND expires_at > now() RETURNING hash', [u.id])).rows[0];
    const given = await hashPassword(String(body.code || '').replace(/\D/g, '').slice(0, 6), u ? u.salt : 'none');
    if (!r || !crypto.timingSafeEqual(Buffer.from(given, 'hex'), Buffer.from(r.hash, 'hex'))) throw fail(400, 'bad_code');
    const used = await pool.query('DELETE FROM resets WHERE user_id = $1 AND hash = $2 RETURNING user_id', [u.id, r.hash]);
    if (!used.rows[0]) throw fail(400, 'bad_code');
    const salt = crypto.randomBytes(16).toString('hex');
    await pool.query('UPDATE users SET salt = $2, hash = $3 WHERE id = $1', [u.id, salt, await hashPassword(password, salt)]);
    await pool.query('DELETE FROM sessions WHERE user_id = $1', [u.id]);
    tries.delete('email ' + email);
    return { token: await newSession(u.id), email };
  },

  'POST /api/logout': async (req) => {
    if (tokenOf(req)) await pool.query('DELETE FROM sessions WHERE token = $1', [fingerprint(tokenOf(req))]);
    return { ok: true };
  },

  // Deletes the account and everything stored for it. Needs the password again.
  'POST /api/delete': async (req) => {
    const userId = await requireUser(req);
    limit('delete ' + userId, 10, 15);
    const { password } = await credentials(req);
    const r = await pool.query('SELECT salt, hash FROM users WHERE id = $1', [userId]);
    if (!(await passwordMatches(r.rows[0], password))) throw fail(403, 'invalid_credentials');
    await pool.query('DELETE FROM users WHERE id = $1', [userId]);
    return { ok: true };
  },

  'GET /api/data': async (req) => {
    const userId = await requireUser(req);
    const r = await pool.query('SELECT k, v FROM kv WHERE user_id = $1', [userId]);
    const data = {};
    r.rows.forEach((row) => { data[row.k] = row.v; });
    return { data };
  },

  // t holds when each value was changed on the device. An older change never replaces a newer one.
  'PUT /api/data': async (req) => {
    const userId = await requireUser(req);
    const body = await readBody(req);
    const now = Date.now();
    const times = body.t && typeof body.t === 'object' ? body.t : {};
    const rows = Object.entries(body.data && typeof body.data === 'object' ? body.data : {})
      .filter(([k, v]) => /^hd-[\w-]{1,60}$/.test(k) && typeof v === 'string' && v.length <= MAX_VALUE);
    if (!rows.length) return { saved: 0 };
    const c = await pool.query('SELECT count(*)::int AS n FROM kv WHERE user_id = $1 AND NOT (k = ANY($2::text[]))', [userId, rows.map((r) => r[0])]);
    if (Number(c.rows[0].n) + rows.length > MAX_KEYS) throw fail(413, 'too_large');
    await pool.query(
      `INSERT INTO kv (user_id, k, v, t)
       SELECT $1::int, x.k, x.v, x.t FROM unnest($2::text[], $3::text[], $4::bigint[]) AS x(k, v, t)
       ON CONFLICT (user_id, k) DO UPDATE SET v = EXCLUDED.v, t = EXCLUDED.t WHERE EXCLUDED.t >= kv.t`,
      [userId, rows.map((r) => r[0]), rows.map((r) => r[1]), rows.map(([k]) => Math.floor(Math.min(now, Number(times[k]) || now)))]);
    return { saved: rows.length };
  }
};

const server = http.createServer(async (req, res) => {
  try {
    if (req.method === 'OPTIONS') return send(req, res, 204);
    const route = routes[req.method + ' ' + String(req.url).split('?')[0]];
    if (!route) throw fail(404, 'not_found');
    send(req, res, 200, await route(req));
  } catch (e) {
    if (!e.status) console.error(e);
    send(req, res, e.status || 500, { error: e.status ? e.message : 'server_error' });
  }
});

init()
  .then(() => {
    const port = process.env.PORT || 10000;
    server.listen(port, () => console.log('listening on ' + port));
  })
  .catch((e) => {
    console.error('startup failed', e);
    process.exit(1);
  });
