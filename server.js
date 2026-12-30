// Healthy lifestyle API: accounts (email + password) and per-user storage.
const http = require('http');
const crypto = require('crypto');
const { Pool } = require('pg');

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.PGSSL ? { rejectUnauthorized: false } : undefined
});
const ORIGIN = process.env.ALLOWED_ORIGIN || '*';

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
  `);
}

function hashPassword(password, salt) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, 64, (err, key) => (err ? reject(err) : resolve(key.toString('hex'))));
  });
}

function send(res, status, body) {
  const headers = {
    'Access-Control-Allow-Origin': ORIGIN,
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Methods': 'GET, PUT, POST, OPTIONS'
  };
  if (status === 204) {
    res.writeHead(204, headers);
    return res.end();
  }
  headers['Content-Type'] = 'application/json; charset=utf-8';
  res.writeHead(status, headers);
  res.end(JSON.stringify(body));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 2000000) {
        reject(new Error('too_large'));
        req.destroy();
      }
    });
    req.on('end', () => {
      try { resolve(raw ? JSON.parse(raw) : {}); } catch (e) { reject(e); }
    });
    req.on('error', reject);
  });
}

async function userIdFromRequest(req) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : '';
  if (!token) return null;
  const r = await pool.query('SELECT user_id FROM sessions WHERE token = $1', [token]);
  return r.rows[0] ? r.rows[0].user_id : null;
}

async function newSession(userId) {
  const token = crypto.randomBytes(32).toString('hex');
  await pool.query('INSERT INTO sessions (token, user_id) VALUES ($1, $2)', [token, userId]);
  return token;
}

const server = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') return send(res, 204);
  const url = new URL(req.url, 'http://localhost');

  try {
    if (req.method === 'GET' && url.pathname === '/') {
      return send(res, 200, { ok: true });
    }

    if (req.method === 'POST' && url.pathname === '/api/signup') {
      const body = await readBody(req);
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      if (!/^\S+@\S+\.\S+$/.test(email)) return send(res, 400, { error: 'invalid_email' });
      if (password.length < 6) return send(res, 400, { error: 'weak_password' });

      const salt = crypto.randomBytes(16).toString('hex');
      const hash = await hashPassword(password, salt);
      let r;
      try {
        r = await pool.query('INSERT INTO users (email, salt, hash) VALUES ($1, $2, $3) RETURNING id', [email, salt, hash]);
      } catch (e) {
        if (e.code === '23505') return send(res, 409, { error: 'email_taken' });
        throw e;
      }
      const token = await newSession(r.rows[0].id);
      return send(res, 200, { token, email });
    }

    if (req.method === 'POST' && url.pathname === '/api/login') {
      const body = await readBody(req);
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      const r = await pool.query('SELECT id, salt, hash FROM users WHERE email = $1', [email]);
      const user = r.rows[0];
      if (!user) return send(res, 401, { error: 'invalid_credentials' });
      const hash = await hashPassword(password, user.salt);
      const ok = crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(user.hash, 'hex'));
      if (!ok) return send(res, 401, { error: 'invalid_credentials' });
      const token = await newSession(user.id);
      return send(res, 200, { token, email });
    }

    if (req.method === 'POST' && url.pathname === '/api/logout') {
      const h = req.headers.authorization || '';
      if (h.startsWith('Bearer ')) {
        await pool.query('DELETE FROM sessions WHERE token = $1', [h.slice(7)]);
      }
      return send(res, 200, { ok: true });
    }

    if (req.method === 'GET' && url.pathname === '/api/data') {
      const userId = await userIdFromRequest(req);
      if (!userId) return send(res, 401, { error: 'unauthorized' });
      const r = await pool.query('SELECT k, v FROM kv WHERE user_id = $1', [userId]);
      const data = {};
      r.rows.forEach((row) => { data[row.k] = row.v; });
      return send(res, 200, { data });
    }

    if (req.method === 'PUT' && url.pathname === '/api/data') {
      const userId = await userIdFromRequest(req);
      if (!userId) return send(res, 401, { error: 'unauthorized' });
      const body = await readBody(req);
      const entries = Object.entries(body.data || {}).filter(([k, v]) =>
        k.indexOf('hd-') === 0 && typeof v === 'string'
      );
      for (const [k, v] of entries) {
        await pool.query(
          'INSERT INTO kv (user_id, k, v) VALUES ($1, $2, $3) ON CONFLICT (user_id, k) DO UPDATE SET v = EXCLUDED.v',
          [userId, k, v]
        );
      }
      return send(res, 200, { saved: entries.length });
    }

    return send(res, 404, { error: 'not_found' });
  } catch (e) {
    console.error(e);
    return send(res, 500, { error: 'server_error' });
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
