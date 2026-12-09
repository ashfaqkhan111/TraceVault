const { Pool } = require('pg');

let pool = null;

function buildConfig() {
  const connStr = (process.env.DATABASE_URL || '').trim();
  if (connStr) {
    return {
      connectionString: connStr,
      ssl: connStr.includes('localhost') || connStr.includes('127.0.0.1')
        ? false
        : { rejectUnauthorized: false },
      max: 5,
      idleTimeoutMillis: 20000,
      connectionTimeoutMillis: 8000,
    };
  }
  const host = (process.env.DB_HOST || '').trim();
  const user = (process.env.DB_USERNAME || '').trim();
  const password = (process.env.DB_PASSWORD || '').trim();
  const database = (process.env.DB_NAME || 'postgres').trim();
  const port = Number(process.env.DB_PORT || 5432);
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
      max: 5,
      idleTimeoutMillis: 20000,
      connectionTimeoutMillis: 8000,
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
  return pool;
}

async function query(text, params) {
  const p = getPool();
  try {
    return await p.query(text, params);
  } catch (err) {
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
  } catch {
    const dbErr = new Error('Database connection failed. Please verify your Supabase DATABASE_URL and credentials.');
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
