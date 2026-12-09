const { Pool } = require('pg');

let pool = null;

function normalizeSupabasePoolerUrl(connStr) {
  // Supabase Session Pooler (port 5432) caps total clients at 15 on free tier,
  // which serverless fan-out on Vercel quickly exhausts (EMAXCONNSESSION).
  // Supabase Transaction Pooler (port 6543) is designed for stateless serverless functions.
  if (connStr.includes('.pooler.supabase.com:5432/')) {
    return connStr.replace('.pooler.supabase.com:5432/', '.pooler.supabase.com:6543/');
  }
  return connStr;
}

function buildConfig() {
  const rawConnStr = (process.env.DATABASE_URL || '').trim();
  if (rawConnStr) {
    const connStr = normalizeSupabasePoolerUrl(rawConnStr);
    return {
      connectionString: connStr,
      ssl: connStr.includes('localhost') || connStr.includes('127.0.0.1')
        ? false
        : { rejectUnauthorized: false },
      max: 1,
      idleTimeoutMillis: 5000,
      connectionTimeoutMillis: 15000,
      allowExitOnIdle: true,
    };
  }
  const host = (process.env.DB_HOST || '').trim();
  const user = (process.env.DB_USERNAME || '').trim();
  const password = (process.env.DB_PASSWORD || '').trim();
  const database = (process.env.DB_NAME || 'postgres').trim();
  let port = Number(process.env.DB_PORT || 5432);
  if (host.includes('.pooler.supabase.com') && port === 5432) {
    port = 6543;
  }
  if (host && user) {
    return {
      host,
      port,
      database,
      user,
      password,
      ssl: host === 'localhost' || host === '127.0.0.1'
        ? false
        : { rejectUnauthorized: false },
      max: 1,
      idleTimeoutMillis: 5000,
      connectionTimeoutMillis: 15000,
      allowExitOnIdle: true,
    };
  }
  return null;
}

function getPool() {
  if (pool) return pool;
  const cfg = buildConfig();
  if (!cfg) {
    const err = new Error('Database is not configured. Set DATABASE_URL (or DB_HOST, DB_USERNAME, DB_PASSWORD) in Vercel Environment Variables.');
    err.statusCode = 503;
    throw err;
  }
  pool = new Pool(cfg);
  pool.on('error', () => {
    // Reset stale pool on unexpected idle disconnect so the next request reconnects cleanly
    pool = null;
  });
  return pool;
}

function isTransientPoolError(err) {
  const msg = String(err && err.message || '');
  return msg.includes('EMAXCONNSESSION') || msg.includes('MaxClientsInSessionMode') || msg.includes('max clients reached');
}

async function query(text, params, attempt = 0) {
  const p = getPool();
  try {
    return await p.query(text, params);
  } catch (err) {
    if (isTransientPoolError(err) && attempt < 2) {
      await new Promise((r) => setTimeout(r, 250 * (attempt + 1)));
      return query(text, params, attempt + 1);
    }
    if (err.code === '23505') {
      const dup = new Error('A record with that unique value already exists.');
      dup.statusCode = 409;
      dup.pgCode = err.code;
      throw dup;
    }
    if (err.code === 'ECONNREFUSED' || err.code === 'ENOTFOUND' || err.code === 'ETIMEDOUT' || err.code === '28P01' || err.code === '3D000') {
      const dbErr = new Error('Database connection failed. Please verify your Supabase DATABASE_URL and credentials.');
      dbErr.statusCode = 503;
      throw dbErr;
    }
    throw err;
  }
}

async function withTransaction(fn) {
  const p = getPool();
  let client;
  try {
    client = await p.connect();
  } catch (err) {
    const dbErr = new Error(
      isTransientPoolError(err)
        ? 'Database connection pool is busy. Please try again in a moment.'
        : 'Database connection failed. Please verify your Supabase DATABASE_URL and credentials.'
    );
    dbErr.statusCode = 503;
    throw dbErr;
  }
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    try { await client.query('ROLLBACK'); } catch { /* ignore */ }
    throw err;
  } finally {
    client.release();
  }
}

module.exports = { query, withTransaction };
