const crypto = require('crypto');
const db = require('./db');

const SESSION_COOKIE = 'TV_SESSION';
const CSRF_COOKIE = 'XSRF-TOKEN';
const SESSION_TTL_SEC = 60 * 60 * 24 * 7; // 7 days
let photoColumnReady = false;

async function ensureUserPhotoColumn(client) {
  if (photoColumnReady) return;
  try {
    const runner = client || db;
    await runner.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS profile_photo TEXT');
  } catch { /* ignore if DB role cannot ALTER; column may already exist */ }
  photoColumnReady = true;
}

function getSecret() {
  const s = (process.env.AUTH_SECRET || process.env.SESSION_SECRET || process.env.DATABASE_URL || '').trim();
  if (!s) {
    const err = new Error('Server auth secret is not configured. Set AUTH_SECRET or DATABASE_URL in Vercel Environment Variables.');
    err.statusCode = 503;
    throw err;
  }
  return crypto.createHash('sha256').update(`tracevault-session:${s}`).digest();
}

function hashPassword(plain) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(plain, salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

function verifyPassword(plain, storedHash) {
  if (!plain || !storedHash) return false;
  if (!storedHash.startsWith('scrypt$')) {
    return false;
  }
  const parts = storedHash.split('$');
  if (parts.length !== 3) return false;
  const [, salt, hexHash] = parts;
  const derived = crypto.scryptSync(plain, salt, 64);
  const expected = Buffer.from(hexHash, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function parseCookies(req) {
  const raw = req.headers.cookie || '';
  const map = {};
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx < 1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    try { map[k] = decodeURIComponent(v); } catch { map[k] = v; }
  }
  return map;
}

function isSecureRequest(req) {
  const proto = (req.headers['x-forwarded-proto'] || '').toLowerCase();
  return proto === 'https' || process.env.VERCEL === '1' || process.env.NODE_ENV === 'production';
}

function appendSetCookie(res, cookieStr) {
  const prev = res.getHeader('Set-Cookie');
  if (!prev) {
    res.setHeader('Set-Cookie', [cookieStr]);
  } else if (Array.isArray(prev)) {
    res.setHeader('Set-Cookie', [...prev, cookieStr]);
  } else {
    res.setHeader('Set-Cookie', [prev, cookieStr]);
  }
}

function signSession(payload) {
  const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', getSecret()).update(body).digest('base64url');
  return `${body}.${sig}`;
}

function verifySession(token) {
  if (!token || !token.includes('.')) return null;
  const [body, sig] = token.split('.');
  if (!body || !sig) return null;
  const expected = crypto.createHmac('sha256', getSecret()).update(body).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!parsed || !parsed.uid || !parsed.exp || parsed.exp < Date.now()) return null;
    return parsed;
  } catch {
    return null;
  }
}

function setSessionCookie(req, res, { userId, sessionId }) {
  const token = signSession({ uid: userId, sid: sessionId, exp: Date.now() + SESSION_TTL_SEC * 1000 });
  const secure = isSecureRequest(req) ? '; Secure' : '';
  appendSetCookie(res, `${SESSION_COOKIE}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_TTL_SEC}${secure}`);
}

function clearSessionCookie(req, res) {
  const secure = isSecureRequest(req) ? '; Secure' : '';
  appendSetCookie(res, `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secure}`);
}

function issueCsrfToken(req, res) {
  const cookies = parseCookies(req);
  let token = cookies[CSRF_COOKIE];
  if (!token || token.length < 32) {
    token = crypto.randomBytes(24).toString('hex');
  }
  const secure = isSecureRequest(req) ? '; Secure' : '';
  appendSetCookie(res, `${CSRF_COOKIE}=${encodeURIComponent(token)}; Path=/; SameSite=Lax; Max-Age=86400${secure}`);
  return token;
}

function verifyCsrf(req) {
  const cookies = parseCookies(req);
  const cookieToken = cookies[CSRF_COOKIE];
  const headerToken = req.headers['x-xsrf-token'] || req.headers['x-csrf-token'];
  if (!cookieToken || !headerToken) {
    const err = new Error('Missing CSRF token. Please refresh and try again.');
    err.statusCode = 403;
    throw err;
  }
  const a = Buffer.from(String(cookieToken));
  const b = Buffer.from(String(headerToken));
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    const err = new Error('Invalid CSRF token. Please refresh and try again.');
    err.statusCode = 403;
    throw err;
  }
}

async function requireAuth(req) {
  const cookies = parseCookies(req);
  const rawCookie = cookies[SESSION_COOKIE];
  const session = verifySession(rawCookie);
  if (!session) {
    const err = new Error('Authentication required. Please sign in.');
    err.statusCode = 401;
    if (rawCookie !== undefined) err.clearSession = true;
    throw err;
  }
  await ensureUserPhotoColumn();
  const { rows } = await db.query(
    `SELECT user_id, account_code, full_name, email, password_hash, account_status, created_at, last_sign_in_at, profile_photo
     FROM users
     WHERE user_id = $1 AND account_status = 'ACTIVE'`,
    [session.uid]
  );
  if (!rows.length) {
    const err = new Error('User account not found or inactive. Please sign in again.');
    err.statusCode = 401;
    err.clearSession = true;
    throw err;
  }
  return { user: rows[0], sessionId: session.sid };
}

function toUserDto(row) {
  return {
    userId: row.user_id,
    accountCode: row.account_code,
    fullName: row.full_name,
    email: row.email,
    accountStatus: row.account_status,
    createdAt: row.created_at,
    lastSignInAt: row.last_sign_in_at,
    profilePhoto: row.profile_photo || null,
  };
}

module.exports = {
  hashPassword,
  verifyPassword,
  parseCookies,
  setSessionCookie,
  clearSessionCookie,
  issueCsrfToken,
  verifyCsrf,
  ensureUserPhotoColumn,
  requireAuth,
  toUserDto,
};
