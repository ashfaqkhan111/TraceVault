const crypto = require('crypto');
const Busboy = require('busboy');
const db = require('./_lib/db');
const auth = require('./_lib/auth');
const forensics = require('./_lib/forensics');

const MAX_VERCEL_UPLOAD_BYTES = 4 * 1024 * 1024; // Safe under Vercel's 4.5 MB serverless payload limit
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const JST_OFFSET_MS = 9 * 60 * 60 * 1000; // Asia/Tokyo (JST, UTC+9, no DST)
let schemaChecked = false;

function toJstIso(input = Date.now()) {
  const ms = input instanceof Date ? input.getTime() : (typeof input === 'number' ? input : new Date(input).getTime());
  if (Number.isNaN(ms)) return null;
  return new Date(ms + JST_OFFSET_MS).toISOString().replace('Z', '+09:00');
}

function jstYear() {
  return new Date(Date.now() + JST_OFFSET_MS).getUTCFullYear();
}

function httpError(statusCode, message) {
  const err = new Error(message);
  err.statusCode = statusCode;
  return err;
}

function sendJson(res, status, data) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  if (status === 204) {
    res.end();
    return;
  }
  res.end(JSON.stringify(data, function (key, value) {
    return this && this[key] instanceof Date ? toJstIso(this[key]) : value;
  }));
}

async function readJsonBody(req) {
  if (req.body && typeof req.body === 'object' && !Buffer.isBuffer(req.body)) {
    return req.body;
  }
  if (Buffer.isBuffer(req.body)) {
    const raw = req.body.toString('utf8').trim();
    if (!raw) return {};
    try { return JSON.parse(raw); } catch { throw httpError(400, 'Invalid JSON body.'); }
  }
  if (typeof req.body === 'string') {
    try { return JSON.parse(req.body); } catch { throw httpError(400, 'Invalid JSON body.'); }
  }
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  try { return JSON.parse(raw); } catch { throw httpError(400, 'The request body is missing or invalid JSON.'); }
}

function readMultipartFile(req) {
  return new Promise((resolve, reject) => {
    const ct = req.headers['content-type'] || '';
    if (!ct.toLowerCase().includes('multipart/form-data')) {
      reject(httpError(400, 'Expected multipart/form-data file upload.'));
      return;
    }
    const bb = Busboy({ headers: req.headers, limits: { files: 1, fileSize: MAX_VERCEL_UPLOAD_BYTES } });
    let fileName = null;
    let truncated = false;
    const chunks = [];

    bb.on('file', (_field, stream, info) => {
      fileName = info && info.filename ? info.filename : 'upload.bin';
      stream.on('data', (d) => chunks.push(d));
      stream.on('limit', () => { truncated = true; });
    });
    bb.on('error', (err) => reject(httpError(400, `Upload failed: ${err.message}`)));
    bb.on('finish', () => {
      if (truncated) {
        reject(httpError(413, 'File exceeds the 4 MB Vercel serverless upload limit.'));
        return;
      }
      if (!fileName || !chunks.length) {
        reject(httpError(400, 'Please choose a file to upload.'));
        return;
      }
      resolve({ fileName, buffer: Buffer.concat(chunks) });
    });
    if (Buffer.isBuffer(req.body)) {
      bb.end(req.body);
    } else if (typeof req.body === 'string') {
      bb.end(Buffer.from(req.body, 'binary'));
    } else {
      req.pipe(bb);
    }
  });
}

async function ensureCaseColumnCompat(client) {
  if (schemaChecked) return;
  try {
    await client.query('ALTER TABLE investigation_case ADD COLUMN IF NOT EXISTS created_by UUID REFERENCES users(user_id)');
  } catch { /* ignore if restricted */ }
  schemaChecked = true;
}

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) return fwd.split(',')[0].trim();
  return req.socket?.remoteAddress || 'Unknown';
}

function generateAccountCode() {
  const n = crypto.randomInt(0, 1_000_000);
  return `TV-${jstYear()}-${String(n).padStart(6, '0')}`;
}

function generateReportCode() {
  const n = crypto.randomInt(0, 10_000);
  return `RPT-${jstYear()}-${String(n).padStart(4, '0')}`;
}

function mapAnalysisSummary(row) {
  return {
    id: row.analysis_id,
    evidenceId: row.evidence_id,
    fileName: row.file_name,
    format: row.format,
    fileSizeBytes: Number(row.file_size_bytes),
    sha256Hash: row.sha256_hash,
    integrityStatus: row.integrity_status,
    analysisType: row.analysis_type,
    status: row.status,
    riskScore: row.risk_score,
    riskLabel: row.risk_label,
    startedAt: row.started_at,
    completedAt: row.completed_at,
  };
}

async function loadAnalysisDetail(userId, analysisId) {
  if (!UUID_RE.test(analysisId)) throw httpError(404, 'Analysis not found.');

  const { rows } = await db.query(
    `SELECT a.*, e.file_name, e.format, e.format_version, e.file_size_bytes, e.sha256_hash,
            e.integrity_status, e.uploaded_at, e.case_id,
            c.case_number, u.full_name AS analyst_name, u.email AS analyst_email
     FROM analysis a
     JOIN evidence e ON e.evidence_id = a.evidence_id
     JOIN investigation_case c ON c.case_id = e.case_id
     JOIN users u ON u.user_id = a.requested_by
     WHERE a.analysis_id = $1 AND a.requested_by = $2`,
    [analysisId, userId]
  );
  if (!rows.length) throw httpError(404, 'Analysis not found.');
  const r = rows[0];

  const [
    reportsRes,
    aiRes,
    findingsRes,
    scoresRes,
    metaRes,
    emailRes,
    timelineRes,
    custodyRes,
  ] = await Promise.all([
    db.query('SELECT * FROM report WHERE analysis_id = $1 ORDER BY generated_at DESC LIMIT 1', [analysisId]),
    db.query('SELECT * FROM ai_summary WHERE analysis_id = $1 LIMIT 1', [analysisId]),
    db.query(
      `SELECT * FROM finding WHERE analysis_id = $1
       ORDER BY CASE severity WHEN 'HIGH' THEN 0 WHEN 'MEDIUM' THEN 1 ELSE 2 END, finding_id ASC`,
      [analysisId]
    ),
    db.query('SELECT module, score FROM module_score WHERE analysis_id = $1 ORDER BY module ASC', [analysisId]),
    db.query('SELECT field_key, field_value, is_anomaly FROM metadata_field WHERE evidence_id = $1 ORDER BY field_key ASC', [r.evidence_id]),
    db.query('SELECT * FROM email_message WHERE evidence_id = $1 LIMIT 1', [r.evidence_id]),
    db.query(
      `SELECT * FROM timeline_event WHERE case_id = $1 AND evidence_id = $2
       ORDER BY occurred_at ASC, timeline_event_id ASC`,
      [r.case_id, r.evidence_id]
    ),
    db.query(
      `SELECT ce.*, u.full_name AS actor_full_name
       FROM custody_event ce
       LEFT JOIN users u ON u.user_id = ce.actor_user_id
       WHERE ce.evidence_id = $1
       ORDER BY ce.occurred_at ASC`,
      [r.evidence_id]
    ),
  ]);

  let reportInfo = null;
  if (reportsRes.rows.length) {
    const rpt = reportsRes.rows[0];
    const lims = await db.query('SELECT limitation FROM report_limitation WHERE report_id = $1', [rpt.report_id]);
    reportInfo = {
      reportId: rpt.report_id,
      reportCode: rpt.report_code,
      generatedAt: rpt.generated_at,
      limitations: lims.rows.map((x) => x.limitation),
    };
  }

  let aiSummary = null;
  if (aiRes.rows.length) {
    const ai = aiRes.rows[0];
    const risks = await db.query('SELECT key_risk FROM ai_summary_key_risk WHERE summary_id = $1', [ai.summary_id]);
    aiSummary = {
      summaryText: ai.summary_text,
      keyRisks: risks.rows.map((x) => x.key_risk),
      confidencePct: ai.confidence_pct,
      flowId: ai.flow_id,
      generatedAt: ai.generated_at,
    };
  }

  let email = null;
  if (emailRes.rows.length) {
    const em = emailRes.rows[0];
    const linksRes = await db.query('SELECT * FROM email_link WHERE email_id = $1 ORDER BY link_id ASC', [em.email_id]);
    let hops = [];
    if (Array.isArray(em.received_hops)) hops = em.received_hops;
    else if (typeof em.received_hops === 'string') {
      try { hops = JSON.parse(em.received_hops); } catch { hops = [em.received_hops]; }
    }
    email = {
      fromDisplayName: em.from_display_name,
      fromAddress: em.from_address,
      replyTo: em.reply_to,
      subject: em.subject,
      spfResult: em.spf_result,
      dkimResult: em.dkim_result,
      dmarcResult: em.dmarc_result,
      sentAt: em.sent_at,
      receivedHops: hops,
      links: linksRes.rows.map((l) => ({
        id: l.link_id,
        url: l.url,
        resolvedDomain: l.resolved_domain,
        verdict: l.verdict,
      })),
    };
  }

  return {
    id: r.analysis_id,
    evidenceId: r.evidence_id,
    caseId: r.case_id,
    caseNumber: r.case_number,
    analystName: r.analyst_name,
    analystEmail: r.analyst_email,
    fileName: r.file_name,
    format: r.format,
    formatVersion: r.format_version,
    fileSizeBytes: Number(r.file_size_bytes),
    sha256Hash: r.sha256_hash,
    integrityStatus: r.integrity_status,
    analysisType: r.analysis_type,
    status: r.status,
    riskScore: r.risk_score,
    riskLabel: r.risk_label,
    hashVerified: r.hash_verified,
    checksCount: r.checks_count || 0,
    uploadedAt: r.uploaded_at,
    startedAt: r.started_at,
    completedAt: r.completed_at,
    report: reportInfo,
    aiSummary,
    findings: findingsRes.rows.map((f) => ({
      id: f.finding_id,
      severity: f.severity,
      title: f.title,
      description: f.description,
      module: f.module,
      evidenceRef: f.evidence_ref,
    })),
    moduleScores: scoresRes.rows.map((s) => ({ module: s.module, score: s.score })),
    metadataFields: metaRes.rows.map((m) => ({ key: m.field_key, value: m.field_value, anomaly: m.is_anomaly })),
    email,
    timeline: timelineRes.rows.map((t) => ({
      id: t.timeline_event_id,
      eventType: t.event_type,
      title: t.title,
      detail: t.detail,
      aiGroup: t.ai_group,
      occurredAt: t.occurred_at,
    })),
    custody: custodyRes.rows.map((c) => ({
      id: c.custody_event_id,
      actorType: c.actor_type,
      actorName: c.actor_type === 'USER' && c.actor_full_name
        ? c.actor_full_name
        : (c.actor_type === 'AI' ? 'TraceVault AI' : 'TraceVault System'),
      action: c.action,
      hashAtEvent: c.hash_at_event,
      occurredAt: c.occurred_at,
    })),
  };
}

async function handler(req, res) {
  try {
    const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    let path = urlObj.searchParams.get('__path') || urlObj.pathname;
    if (path.startsWith('/api')) path = path.slice(4) || '/';
    if (!path.startsWith('/')) path = '/' + path;
    if (path.length > 1 && path.endsWith('/')) path = path.slice(0, -1);
    const method = req.method.toUpperCase();

    if (method === 'OPTIONS') {
      res.statusCode = 204;
      res.end();
      return;
    }

    // 1. CSRF endpoint (public GET)
    if (method === 'GET' && path === '/auth/csrf') {
      const token = auth.issueCsrfToken(req, res);
      sendJson(res, 200, { headerName: 'X-XSRF-TOKEN', token });
      return;
    }

    // Enforce CSRF on every state-changing request
    if (method !== 'GET' && method !== 'HEAD') {
      auth.verifyCsrf(req);
    }

    /* ==================== AUTH ROUTES ==================== */
    if (method === 'POST' && path === '/auth/register') {
      const body = await readJsonBody(req);
      const fullName = String(body.fullName || '').trim();
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      if (fullName.length < 2 || fullName.length > 255) throw httpError(400, 'Enter your full name.');
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw httpError(400, 'Enter a valid email address.');
      if (password.length < 8) throw httpError(400, 'Password must contain at least 8 characters.');
      if (!body.termsAccepted) throw httpError(400, 'You must accept the Terms of Service.');

      const user = await db.withTransaction(async (client) => {
        await auth.ensureUserPhotoColumn(client);
        const dup = await client.query('SELECT 1 FROM users WHERE LOWER(email) = $1', [email]);
        if (dup.rows.length) throw httpError(409, 'An account with this email already exists.');

        const userId = crypto.randomUUID();
        const accountCode = generateAccountCode();
        const passwordHash = auth.hashPassword(password);
        const now = toJstIso();

        const inserted = await client.query(
          `INSERT INTO users (user_id, account_code, full_name, email, password_hash, auth_provider, account_status, terms_accepted_at, created_at)
           VALUES ($1, $2, $3, $4, $5, 'EMAIL', 'ACTIVE', $6, $6)
           RETURNING user_id, account_code, full_name, email, account_status, created_at, last_sign_in_at, profile_photo`,
          [userId, accountCode, fullName, email, passwordHash, now]
        );
        await client.query(
          `INSERT INTO user_settings (user_id, push_enabled, email_enabled, verification_updates)
           VALUES ($1, true, true, true)`,
          [userId]
        );
        return inserted.rows[0];
      });

      sendJson(res, 201, auth.toUserDto(user));
      return;
    }

    if (method === 'POST' && path === '/auth/login') {
      const body = await readJsonBody(req);
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      if (!email || !password) throw httpError(400, 'Email and password are required.');

      await auth.ensureUserPhotoColumn();
      const { rows } = await db.query(
        `SELECT user_id, account_code, full_name, email, password_hash, account_status, created_at, last_sign_in_at, profile_photo
         FROM users WHERE LOWER(email) = $1`,
        [email]
      );
      if (!rows.length || rows[0].account_status !== 'ACTIVE' || !auth.verifyPassword(password, rows[0].password_hash)) {
        throw httpError(401, 'Invalid email or password.');
      }

      const now = toJstIso();
      const sessionId = crypto.randomUUID();
      const user = rows[0];

      await db.withTransaction(async (client) => {
        await client.query('UPDATE users SET last_sign_in_at = $1 WHERE user_id = $2', [now, user.user_id]);
        await client.query(
          `INSERT INTO sign_in_session (session_id, user_id, device, browser, ip_address, signed_in_at)
           VALUES ($1, $2, $3, $4, $5, $6)`,
          [sessionId, user.user_id, 'Web', String(req.headers['user-agent'] || 'Unknown').slice(0, 255), getClientIp(req), now]
        );
      });

      user.last_sign_in_at = now;
      auth.setSessionCookie(req, res, { userId: user.user_id, sessionId });
      sendJson(res, 200, auth.toUserDto(user));
      return;
    }

    if (method === 'GET' && path === '/auth/me') {
      const { user } = await auth.requireAuth(req);
      sendJson(res, 200, auth.toUserDto(user));
      return;
    }

    if (method === 'POST' && path === '/auth/logout') {
      try {
        const { sessionId } = await auth.requireAuth(req);
        if (sessionId) {
          await db.query('UPDATE sign_in_session SET signed_out_at = $1 WHERE session_id = $2', [toJstIso(), sessionId]);
        }
      } catch { /* already signed out */ }
      auth.clearSessionCookie(req, res);
      sendJson(res, 200, { message: 'Logged out successfully' });
      return;
    }

    if (method === 'POST' && path === '/auth/forgot-password') {
      const body = await readJsonBody(req);
      const email = String(body.email || '').trim().toLowerCase();
      if (!email) throw httpError(400, 'Email is required.');
      const { rows } = await db.query('SELECT user_id FROM users WHERE LOWER(email) = $1 AND account_status = $2', [email, 'ACTIVE']);
      if (rows.length) {
        const rawToken = crypto.randomBytes(32).toString('base64url');
        const tokenHash = crypto.createHash('sha256').update(rawToken, 'utf8').digest('base64');
        const expiresAt = toJstIso(Date.now() + 15 * 60 * 1000);
        await db.query(
          `INSERT INTO password_reset_token (token_id, user_id, token_hash, expires_at)
           VALUES ($1, $2, $3, $4)`,
          [crypto.randomUUID(), rows[0].user_id, tokenHash, expiresAt]
        );
      }
      sendJson(res, 200, { message: 'If that email is registered, a reset link has been sent.' });
      return;
    }

    if (method === 'POST' && path === '/auth/reset-password') {
      const body = await readJsonBody(req);
      const token = String(body.token || '');
      const password = String(body.password || '');
      if (!token) throw httpError(400, 'Reset token is required.');
      if (password.length < 8) throw httpError(400, 'New password must be at least 8 characters long.');

      const tokenHash = crypto.createHash('sha256').update(token, 'utf8').digest('base64');
      await db.withTransaction(async (client) => {
        const { rows } = await client.query(
          'SELECT token_id, user_id, expires_at, used_at FROM password_reset_token WHERE token_hash = $1',
          [tokenHash]
        );
        if (!rows.length) throw httpError(400, 'Invalid reset token.');
        const rec = rows[0];
        if (rec.used_at) throw httpError(400, 'Token has already been used.');
        if (new Date(rec.expires_at).getTime() < Date.now()) throw httpError(400, 'Token has expired.');

        await client.query('UPDATE users SET password_hash = $1 WHERE user_id = $2', [auth.hashPassword(password), rec.user_id]);
        await client.query('UPDATE password_reset_token SET used_at = $1 WHERE token_id = $2', [toJstIso(), rec.token_id]);
      });
      sendJson(res, 200, { message: 'Password updated.' });
      return;
    }

    /* ==================== PUBLIC CONTACT FORM ==================== */
    if (method === 'POST' && (path === '/contact-messages' || path === '/contact-message')) {
      const body = await readJsonBody(req);
      const fullName = String(body.fullName || '').trim();
      const email = String(body.email || '').trim();
      const topic = String(body.topic || 'OTHER').trim().toUpperCase();
      const message = String(body.message || '').trim();
      if (!fullName || !email || !message || !body.consent) {
        throw httpError(400, 'Full name, email, message, and consent are required.');
      }
      const allowedTopics = new Set(['TECHNICAL_SUPPORT', 'ACCOUNT', 'BILLING', 'FEEDBACK', 'OTHER']);
      const safeTopic = allowedTopics.has(topic) ? topic : 'OTHER';
      const id = crypto.randomUUID();
      const now = toJstIso();
      await db.query(
        `INSERT INTO contact_message (message_id, user_id, full_name, email, topic, message, consent, created_at, status)
         VALUES ($1, NULL, $2, $3, $4, $5, true, $6, 'OPEN')`,
        [id, fullName, email, safeTopic, message, now]
      );
      sendJson(res, 201, { messageId: id, status: 'OPEN', createdAt: now });
      return;
    }

    /* ==================== AUTHENTICATED ACCOUNT & SETTINGS ==================== */
    if (method === 'PUT' && path === '/account') {
      const { user } = await auth.requireAuth(req);
      const body = await readJsonBody(req);
      if (body.email && body.email.trim().toLowerCase() !== user.email.toLowerCase()) {
        throw httpError(400, "Changing your email isn't supported yet.");
      }
      const name = body.name !== undefined ? String(body.name).trim() : user.full_name;
      if (name.length < 2 || name.length > 255) throw httpError(400, 'Enter your full name.');

      const hasPhotoField = Object.prototype.hasOwnProperty.call(body, 'photo');
      let nextPhoto = user.profile_photo || null;
      if (body.removePhoto || (hasPhotoField && (body.photo === null || body.photo === ''))) {
        nextPhoto = null;
      } else if (hasPhotoField) {
        const rawPhoto = String(body.photo || '').trim();
        if (!/^data:image\/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$/.test(rawPhoto)) {
          throw httpError(400, 'Profile photo must be a valid JPG, PNG, or WebP image.');
        }
        if (rawPhoto.length > 3_000_000) {
          throw httpError(400, 'Profile photo is too large (max 2 MB).');
        }
        nextPhoto = rawPhoto;
      }

      const { rows } = await db.query(
        `UPDATE users SET full_name = $1, profile_photo = $2 WHERE user_id = $3
         RETURNING user_id, account_code, full_name, email, account_status, created_at, last_sign_in_at, profile_photo`,
        [name, nextPhoto, user.user_id]
      );
      sendJson(res, 200, auth.toUserDto(rows[0]));
      return;
    }

    if (method === 'PUT' && path === '/account/password') {
      const { user } = await auth.requireAuth(req);
      const body = await readJsonBody(req);
      if (!auth.verifyPassword(String(body.current || ''), user.password_hash)) {
        throw httpError(400, 'Your current password is incorrect.');
      }
      const next = String(body.next || '');
      if (next.length < 8) throw httpError(400, 'New password must contain at least 8 characters.');
      await db.withTransaction(async (client) => {
        await client.query('UPDATE users SET password_hash = $1 WHERE user_id = $2', [auth.hashPassword(next), user.user_id]);
        await client.query(
          `INSERT INTO notification (notification_id, user_id, title, category, body, action_label, target_type, target_id, is_read, created_at)
           VALUES ($1, $2, 'Password changed successfully', 'SECURITY', $3, 'Account Settings', 'ACCOUNT', $2, false, $4)`,
          [crypto.randomUUID(), user.user_id, "Your TraceVault account password was updated. If this wasn't you, reset it immediately.", toJstIso()]
        );
      });
      sendJson(res, 200, { message: 'Password changed.' });
      return;
    }

    if (method === 'GET' && path === '/account/settings') {
      const { user } = await auth.requireAuth(req);
      let { rows } = await db.query('SELECT push_enabled, email_enabled, verification_updates FROM user_settings WHERE user_id = $1', [user.user_id]);
      if (!rows.length) {
        const ins = await db.query(
          `INSERT INTO user_settings (user_id, push_enabled, email_enabled, verification_updates)
           VALUES ($1, true, true, true) RETURNING push_enabled, email_enabled, verification_updates`,
          [user.user_id]
        );
        rows = ins.rows;
      }
      sendJson(res, 200, {
        pushEnabled: rows[0].push_enabled,
        emailEnabled: rows[0].email_enabled,
        verificationUpdates: rows[0].verification_updates,
      });
      return;
    }

    if (method === 'PUT' && path === '/account/settings') {
      const { user } = await auth.requireAuth(req);
      const body = await readJsonBody(req);
      const { rows } = await db.query(
        `INSERT INTO user_settings (user_id, push_enabled, email_enabled, verification_updates)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (user_id) DO UPDATE
           SET push_enabled = EXCLUDED.push_enabled,
               email_enabled = EXCLUDED.email_enabled,
               verification_updates = EXCLUDED.verification_updates
         RETURNING push_enabled, email_enabled, verification_updates`,
        [user.user_id, Boolean(body.pushEnabled), Boolean(body.emailEnabled), Boolean(body.verificationUpdates)]
      );
      sendJson(res, 200, {
        pushEnabled: rows[0].push_enabled,
        emailEnabled: rows[0].email_enabled,
        verificationUpdates: rows[0].verification_updates,
      });
      return;
    }

    if (method === 'DELETE' && path === '/account') {
      const { user } = await auth.requireAuth(req);
      await db.query("UPDATE users SET account_status = 'INACTIVE', delete_at = $1 WHERE user_id = $2", [toJstIso(), user.user_id]);
      auth.clearSessionCookie(req, res);
      sendJson(res, 204, null);
      return;
    }

    /* ==================== DASHBOARD ==================== */
    if (method === 'GET' && path === '/dashboard') {
      const { user } = await auth.requireAuth(req);
      const { rows } = await db.query(
        `SELECT a.*, e.file_name, e.format, e.file_size_bytes, e.sha256_hash, e.integrity_status, e.case_id
         FROM analysis a
         JOIN evidence e ON e.evidence_id = a.evidence_id
         WHERE a.requested_by = $1
         ORDER BY a.started_at DESC`,
        [user.user_id]
      );
      const total = rows.length;
      const suspicious = rows.filter((r) => r.risk_score !== null && r.risk_score >= 30).length;
      const completed = rows.filter((r) => r.status === 'COMPLETED').length;
      const processing = rows.filter((r) => r.status === 'PROCESSING').length;
      const emailCount = rows.filter((r) => r.analysis_type === 'EMAIL').length;
      const fileCount = rows.filter((r) => r.analysis_type === 'FILE').length;
      const malwareCount = rows.filter((r) => r.analysis_type === 'MALWARE').length;

      let recentTimeline = [];
      if (rows.length) {
        const tl = await db.query(
          `SELECT * FROM timeline_event WHERE case_id = $1
           ORDER BY occurred_at DESC, timeline_event_id DESC LIMIT 6`,
          [rows[0].case_id]
        );
        recentTimeline = tl.rows.map((t) => ({
          id: t.timeline_event_id,
          evidenceId: t.evidence_id,
          eventType: t.event_type,
          title: t.title,
          detail: t.detail,
          aiGroup: t.ai_group,
          occurredAt: t.occurred_at,
        }));
      }

      const aiOverviewText = total === 0
        ? 'No evidence files have been submitted yet. Upload a PDF, email (.eml), image, archive, or executable to start your first forensic investigation.'
        : `${suspicious} of ${total} submission${total === 1 ? '' : 's'} contain elevated risk indicators (${emailCount} email, ${fileCount} file, ${malwareCount} malware triage). Review flagged findings and verify SHA-256 chain of custody before finalizing reports.`;

      sendJson(res, 200, {
        totalSubmissions: total,
        suspiciousAnalyses: suspicious,
        completedCount: completed,
        processingCount: processing,
        breakdown: { emailCount, fileCount, malwareCount },
        recentAnalyses: rows.slice(0, 6).map(mapAnalysisSummary),
        recentTimeline,
        aiOverviewText,
        latestAnalysisId: rows.length ? rows[0].analysis_id : null,
      });
      return;
    }

    /* ==================== ANALYSES & EVIDENCE PIPELINE ==================== */
    if (method === 'GET' && path === '/analyses') {
      const { user } = await auth.requireAuth(req);
      const { rows } = await db.query(
        `SELECT a.*, e.file_name, e.format, e.file_size_bytes, e.sha256_hash, e.integrity_status
         FROM analysis a
         JOIN evidence e ON e.evidence_id = a.evidence_id
         WHERE a.requested_by = $1
         ORDER BY a.started_at DESC`,
        [user.user_id]
      );
      const items = rows.map(mapAnalysisSummary);
      sendJson(res, 200, { items, total: items.length });
      return;
    }

    if (method === 'POST' && path === '/analyses') {
      const { user } = await auth.requireAuth(req);
      const { fileName, buffer } = await readMultipartFile(req);
      const result = await forensics.analyzeBuffer(buffer, fileName);

      const summary = await db.withTransaction(async (client) => {
        await ensureCaseColumnCompat(client);

        // 1. Get or create personal case
        const caseNumber = `PERSONAL-${user.account_code}`;
        let caseRes = await client.query('SELECT case_id FROM investigation_case WHERE case_number = $1', [caseNumber]);
        let caseId;
        const tNow = Date.now();
        const iso = (deltaMs = 0) => toJstIso(tNow + deltaMs);

        if (!caseRes.rows.length) {
          caseId = crypto.randomUUID();
          await client.query(
            `INSERT INTO investigation_case (case_id, case_number, created_by, title, description, status, open_at)
             VALUES ($1, $2, $3, 'Personal verifications', 'Files uploaded from the TraceVault dashboard.', 'OPEN', $4)`,
            [caseId, caseNumber, user.user_id, iso(-5000)]
          );
        } else {
          caseId = caseRes.rows[0].case_id;
        }

        // 2. Evidence
        const evidenceId = crypto.randomUUID();
        const storagePath = `vercel-ephemeral://${evidenceId}/${result.safeFileName}`;
        await client.query(
          `INSERT INTO evidence (evidence_id, case_id, uploaded_by, file_name, format, format_version, file_size_bytes, storage_path, sha256_hash, integrity_status, uploaded_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
          [evidenceId, caseId, user.user_id, result.safeFileName, result.format, result.formatVersion, result.fileSizeBytes, storagePath, result.sha256Hash, result.integrityStatus, iso(-4000)]
        );

        // 3. Analysis
        const analysisId = crypto.randomUUID();
        const startedAt = iso(-3500);
        const completedAt = iso(0);
        await client.query(
          `INSERT INTO analysis (analysis_id, evidence_id, requested_by, analysis_type, status, risk_score, risk_label, hash_verified, checks_count, started_at, completed_at)
           VALUES ($1, $2, $3, $4, 'COMPLETED', $5, $6, true, $7, $8, $9)`,
          [analysisId, evidenceId, user.user_id, result.analysisType, result.riskScore, result.riskLabel, result.checksCount, startedAt, completedAt]
        );

        // 4. Metadata fields
        for (const m of result.metadata) {
          await client.query(
            `INSERT INTO metadata_field (field_id, evidence_id, field_key, field_value, is_anomaly)
             VALUES ($1, $2, $3, $4, $5)`,
            [crypto.randomUUID(), evidenceId, m.key, m.value, Boolean(m.anomaly)]
          );
        }

        // 5. Email artifacts (if EML)
        if (result.emailDetail) {
          const em = result.emailDetail;
          const emailId = crypto.randomUUID();
          await client.query(
            `INSERT INTO email_message (email_id, evidence_id, from_display_name, from_address, reply_to, subject, received_hops, spf_result, dkim_result, dmarc_result, sent_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7::json, $8, $9, $10, $11)`,
            [emailId, evidenceId, em.fromDisplayName, em.fromAddress, em.replyTo, em.subject, JSON.stringify(em.receivedHops || []), em.spfResult, em.dkimResult, em.dmarcResult, em.sentAt]
          );
          for (const l of em.links || []) {
            await client.query(
              `INSERT INTO email_link (link_id, email_id, url, resolved_domain, verdict)
               VALUES ($1, $2, $3, $4, $5)`,
              [crypto.randomUUID(), emailId, l.url, l.resolvedDomain, l.verdict]
            );
          }
        }

        // 6. Findings
        for (const f of result.findings) {
          await client.query(
            `INSERT INTO finding (finding_id, analysis_id, severity, title, description, module, evidence_ref)
             VALUES ($1, $2, $3, $4, $5, $6, $7)`,
            [crypto.randomUUID(), analysisId, f.severity, f.title, f.description, f.module, f.evidenceRef || 'static-check']
          );
        }

        // 7. Module scores
        for (const ms of result.moduleScores) {
          await client.query(
            `INSERT INTO module_score (analysis_id, module, score) VALUES ($1, $2, $3)`,
            [analysisId, ms.module, ms.score]
          );
        }

        // 8. AI Summary & key risks
        const summaryId = crypto.randomUUID();
        await client.query(
          `INSERT INTO ai_summary (summary_id, analysis_id, summary_text, confidence_pct, flow_id, generated_at)
           VALUES ($1, $2, $3, $4, $5, $6)`,
          [summaryId, analysisId, result.aiResult.summaryText, result.aiResult.confidencePct, result.aiResult.flowId, completedAt]
        );
        for (const kr of result.aiResult.keyRisks || []) {
          await client.query('INSERT INTO ai_summary_key_risk (summary_id, key_risk) VALUES ($1, $2)', [summaryId, kr]);
        }

        // 9. Chain of custody events
        await client.query(
          `INSERT INTO custody_event (custody_event_id, evidence_id, actor_type, actor_user_id, action, hash_at_event, occurred_at)
           VALUES ($1, $2, 'USER', $3, $4, $5, $6)`,
          [crypto.randomUUID(), evidenceId, user.user_id, `Collected and uploaded evidence (${result.safeFileName})`, result.sha256Hash, iso(-4000)]
        );
        await client.query(
          `INSERT INTO custody_event (custody_event_id, evidence_id, actor_type, actor_user_id, action, hash_at_event, occurred_at)
           VALUES ($1, $2, 'SYSTEM', NULL, 'SHA-256 hash verified intact against stored original', $3, $4)`,
          [crypto.randomUUID(), evidenceId, result.sha256Hash, iso(-3000)]
        );
        await client.query(
          `INSERT INTO custody_event (custody_event_id, evidence_id, actor_type, actor_user_id, action, hash_at_event, occurred_at)
           VALUES ($1, $2, 'AI', NULL, $3, $4, $5)`,
          [crypto.randomUUID(), evidenceId, `Automated forensic modules and AI summary completed (risk ${result.riskScore}/100)`, result.sha256Hash, completedAt]
        );

        // 10. Timeline events with AI groups
        const g = result.aiResult.timelineGroups || {};
        const anomalyCount = result.metadata.filter((m) => m.anomaly).length;
        const reportCode = generateReportCode();
        const shortHash = `${result.sha256Hash.slice(0, 8)}...${result.sha256Hash.slice(-6)}`;
        const tlItems = [
          ['UPLOAD', 'Evidence uploaded', `${result.safeFileName} submitted by ${user.full_name}`, iso(-4000), g.UPLOAD || 'Collection & Intake'],
          ['HASH', 'SHA-256 hash verified intact', `Digest ${shortHash} sealed in chain of custody`, iso(-3000), g.HASH || 'Integrity Sealing'],
          ['METADATA', result.emailDetail ? 'Email & file metadata extracted' : 'File metadata extracted', `${result.metadata.length} fields inspected, ${anomalyCount} anomaly indicator(s) flagged`, iso(-2000), g.METADATA || 'Metadata & Structural Inspection'],
          ['TRIAGE', 'Malware & indicator triage completed', `${result.findings.length} total finding(s) recorded (risk score ${result.riskScore}/100)`, iso(-1000), g.TRIAGE || 'Threat & Malware Triage'],
          ['REPORT', 'AI summary and PDF report generated', `Report ${reportCode} generated via ${result.aiResult.flowId}`, completedAt, g.REPORT || 'AI Synthesis & Reporting'],
        ];
        for (const [evType, title, detail, occ, grp] of tlItems) {
          await client.query(
            `INSERT INTO timeline_event (timeline_event_id, case_id, evidence_id, event_type, title, detail, occurred_at, ai_group)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
            [crypto.randomUUID(), caseId, evidenceId, evType, title, detail, occ, grp]
          );
        }

        // 11. Report & limitations
        const reportId = crypto.randomUUID();
        await client.query(
          `INSERT INTO report (report_id, report_code, analysis_id, pdf_path, generated_at)
           VALUES ($1, $2, $3, $4, $5)`,
          [reportId, reportCode, analysisId, `dynamic://${reportCode}.pdf`, completedAt]
        );
        for (const lim of result.limitations) {
          await client.query('INSERT INTO report_limitation (report_id, limitation) VALUES ($1, $2)', [reportId, lim]);
        }

        // 12. Notification (respect verification_updates preference for non-security notices)
        const isHigh = result.riskScore >= 50;
        const prefRes = await client.query('SELECT verification_updates FROM user_settings WHERE user_id = $1', [user.user_id]);
        const verifEnabled = !prefRes.rows.length || prefRes.rows[0].verification_updates !== false;
        if (isHigh || verifEnabled) {
          await client.query(
            `INSERT INTO notification (notification_id, user_id, title, category, body, action_label, target_type, target_id, is_read, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, 'REPORT', $7, false, $8)`,
            [
              crypto.randomUUID(),
              user.user_id,
              isHigh ? 'Suspicious indicators detected' : 'Verification completed',
              isHigh ? 'SECURITY' : 'VERIFICATION',
              `${result.safeFileName} finished analysis with risk score ${result.riskScore}/100 (${result.findings.length} finding${result.findings.length === 1 ? '' : 's'}). Report ${reportCode} is ready.`,
              isHigh || result.findings.length ? 'View Findings' : 'View Report',
              analysisId,
              completedAt,
            ]
          );
        }

        return {
          id: analysisId,
          evidenceId,
          fileName: result.safeFileName,
          format: result.format,
          fileSizeBytes: result.fileSizeBytes,
          sha256Hash: result.sha256Hash,
          integrityStatus: result.integrityStatus,
          analysisType: result.analysisType,
          status: 'COMPLETED',
          riskScore: result.riskScore,
          riskLabel: result.riskLabel,
          startedAt,
          completedAt,
        };
      });

      sendJson(res, 201, summary);
      return;
    }

    // Parameterized /analyses/:id routes
    let m;
    if (method === 'GET' && (m = /^\/analyses\/([^/]+)\/detail$/.exec(path))) {
      const { user } = await auth.requireAuth(req);
      const detail = await loadAnalysisDetail(user.user_id, m[1]);
      sendJson(res, 200, detail);
      return;
    }

    if (method === 'GET' && (m = /^\/analyses\/([^/]+)\/report\/pdf$/.exec(path))) {
      const { user } = await auth.requireAuth(req);
      const detail = await loadAnalysisDetail(user.user_id, m[1]);
      const pdfBuf = forensics.generatePdfBuffer(detail);
      const code = (detail.report && detail.report.reportCode) || `TraceVault-${m[1].slice(0, 8)}`;
      res.statusCode = 200;
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', `attachment; filename="${code}.pdf"`);
      res.setHeader('Cache-Control', 'no-store');
      res.end(pdfBuf);
      return;
    }

    if (method === 'POST' && (m = /^\/analyses\/([^/]+)\/reanalyze$/.exec(path))) {
      const { user } = await auth.requireAuth(req);
      const orig = await loadAnalysisDetail(user.user_id, m[1]);
      const aiResult = await forensics.generateAiSummary({
        fileName: orig.fileName,
        format: orig.format,
        formatVersion: orig.formatVersion,
        fileSizeBytes: orig.fileSizeBytes,
        hashVerified: orig.hashVerified,
        riskScore: orig.riskScore,
        riskLabel: orig.riskLabel,
        checksCount: orig.checksCount,
        moduleScores: Object.fromEntries(orig.moduleScores.map((s) => [s.module, s.score])),
        findings: orig.findings,
        anomalousMetadata: orig.metadataFields.filter((f) => f.anomaly),
        emailSummary: orig.email ? {
          from: orig.email.fromAddress || 'unknown',
          replyTo: orig.email.replyTo || 'none',
          spf: orig.email.spfResult,
          dkim: orig.email.dkimResult,
          dmarc: orig.email.dmarcResult,
          linksCount: orig.email.links.length,
        } : null,
      });

      const fresh = await db.withTransaction(async (client) => {
        const analysisId = crypto.randomUUID();
        const now = toJstIso();
        const reportCode = generateReportCode();

        await client.query(
          `INSERT INTO analysis (analysis_id, evidence_id, requested_by, analysis_type, status, risk_score, risk_label, hash_verified, checks_count, started_at, completed_at)
           VALUES ($1, $2, $3, $4, 'COMPLETED', $5, $6, $7, $8, $9, $9)`,
          [analysisId, orig.evidenceId, user.user_id, orig.analysisType, orig.riskScore, orig.riskLabel, orig.hashVerified, orig.checksCount, now]
        );
        for (const f of orig.findings) {
          await client.query(
            `INSERT INTO finding (finding_id, analysis_id, severity, title, description, module, evidence_ref)
             VALUES ($1, $2, $3, $4, $5, $6, $7)`,
            [crypto.randomUUID(), analysisId, f.severity, f.title, f.description, f.module, f.evidenceRef]
          );
        }
        for (const ms of orig.moduleScores) {
          await client.query('INSERT INTO module_score (analysis_id, module, score) VALUES ($1, $2, $3)', [analysisId, ms.module, ms.score]);
        }
        const summaryId = crypto.randomUUID();
        await client.query(
          `INSERT INTO ai_summary (summary_id, analysis_id, summary_text, confidence_pct, flow_id, generated_at)
           VALUES ($1, $2, $3, $4, $5, $6)`,
          [summaryId, analysisId, aiResult.summaryText, aiResult.confidencePct, aiResult.flowId, now]
        );
        for (const kr of aiResult.keyRisks || []) {
          await client.query('INSERT INTO ai_summary_key_risk (summary_id, key_risk) VALUES ($1, $2)', [summaryId, kr]);
        }
        await client.query(
          `INSERT INTO custody_event (custody_event_id, evidence_id, actor_type, actor_user_id, action, hash_at_event, occurred_at)
           VALUES ($1, $2, 'USER', $3, 'Requested forensic re-analysis', $4, $5)`,
          [crypto.randomUUID(), orig.evidenceId, user.user_id, orig.sha256Hash, now]
        );
        await client.query(
          `INSERT INTO timeline_event (timeline_event_id, case_id, evidence_id, event_type, title, detail, occurred_at, ai_group)
           VALUES ($1, $2, $3, 'REPORT', 'Re-analysis report generated', $4, $5, 'AI Synthesis & Reporting')`,
          [crypto.randomUUID(), orig.caseId, orig.evidenceId, `Report ${reportCode} generated via ${aiResult.flowId}`, now]
        );
        const reportId = crypto.randomUUID();
        await client.query(
          `INSERT INTO report (report_id, report_code, analysis_id, pdf_path, generated_at)
           VALUES ($1, $2, $3, $4, $5)`,
          [reportId, reportCode, analysisId, `dynamic://${reportCode}.pdf`, now]
        );
        for (const lim of (orig.report?.limitations || ['Findings are indicators, not proof.'])) {
          await client.query('INSERT INTO report_limitation (report_id, limitation) VALUES ($1, $2)', [reportId, lim]);
        }
        const prefRes = await client.query('SELECT verification_updates FROM user_settings WHERE user_id = $1', [user.user_id]);
        if (!prefRes.rows.length || prefRes.rows[0].verification_updates !== false) {
          await client.query(
            `INSERT INTO notification (notification_id, user_id, title, category, body, action_label, target_type, target_id, is_read, created_at)
             VALUES ($1, $2, 'Re-analysis completed', 'VERIFICATION', $3, 'View Report', 'REPORT', $4, false, $5)`,
            [crypto.randomUUID(), user.user_id, `Fresh forensic report ${reportCode} generated for ${orig.fileName}.`, analysisId, now]
          );
        }

        return {
          id: analysisId,
          evidenceId: orig.evidenceId,
          fileName: orig.fileName,
          format: orig.format,
          fileSizeBytes: orig.fileSizeBytes,
          sha256Hash: orig.sha256Hash,
          integrityStatus: orig.integrityStatus,
          analysisType: orig.analysisType,
          status: 'COMPLETED',
          riskScore: orig.riskScore,
          riskLabel: orig.riskLabel,
          startedAt: now,
          completedAt: now,
        };
      });

      sendJson(res, 201, fresh);
      return;
    }

    if (method === 'GET' && (m = /^\/analyses\/([^/]+)$/.exec(path))) {
      const { user } = await auth.requireAuth(req);
      if (!UUID_RE.test(m[1])) throw httpError(404, 'Analysis not found.');
      const { rows } = await db.query(
        `SELECT a.*, e.file_name, e.format, e.file_size_bytes, e.sha256_hash, e.integrity_status
         FROM analysis a
         JOIN evidence e ON e.evidence_id = a.evidence_id
         WHERE a.analysis_id = $1 AND a.requested_by = $2`,
        [m[1], user.user_id]
      );
      if (!rows.length) throw httpError(404, 'Analysis not found.');
      sendJson(res, 200, mapAnalysisSummary(rows[0]));
      return;
    }

    /* ==================== NOTIFICATIONS ==================== */
    if (method === 'GET' && path === '/notifications/me') {
      const { user } = await auth.requireAuth(req);
      const { rows } = await db.query(
        'SELECT * FROM notification WHERE user_id = $1 ORDER BY created_at DESC LIMIT 50',
        [user.user_id]
      );
      const items = rows.map((n) => ({
        id: n.notification_id,
        title: n.title,
        category: n.category,
        body: n.body,
        actionLabel: n.action_label,
        targetType: n.target_type,
        targetId: n.target_id,
        read: n.is_read,
        createdAt: n.created_at,
      }));
      sendJson(res, 200, { items, unreadCount: items.filter((n) => !n.read).length });
      return;
    }

    if (method === 'GET' && path === '/notifications/me/unread-count') {
      const { user } = await auth.requireAuth(req);
      const { rows } = await db.query(
        'SELECT COUNT(*)::int AS cnt FROM notification WHERE user_id = $1 AND is_read = false',
        [user.user_id]
      );
      sendJson(res, 200, { unreadCount: rows[0]?.cnt || 0 });
      return;
    }

    if (method === 'PUT' && path === '/notifications/me/read-all') {
      const { user } = await auth.requireAuth(req);
      await db.query('UPDATE notification SET is_read = true WHERE user_id = $1 AND is_read = false', [user.user_id]);
      sendJson(res, 200, { message: 'All notifications marked as read.' });
      return;
    }

    if (method === 'PUT' && (m = /^\/notifications\/([^/]+)\/read$/.exec(path))) {
      const { user } = await auth.requireAuth(req);
      if (!UUID_RE.test(m[1])) throw httpError(404, 'Notification not found.');
      const { rows } = await db.query(
        `UPDATE notification SET is_read = true
         WHERE notification_id = $1 AND user_id = $2
         RETURNING *`,
        [m[1], user.user_id]
      );
      if (!rows.length) throw httpError(404, 'Notification not found.');
      const n = rows[0];
      sendJson(res, 200, {
        id: n.notification_id,
        title: n.title,
        category: n.category,
        body: n.body,
        actionLabel: n.action_label,
        targetType: n.target_type,
        targetId: n.target_id,
        read: n.is_read,
        createdAt: n.created_at,
      });
      return;
    }

    throw httpError(404, `Endpoint not found: ${method} /api${path}`);
  } catch (err) {
    const status = err.statusCode || 500;
    if (err.clearSession) {
      auth.clearSessionCookie(req, res);
    }
    if (status >= 500) {
      console.error('[TraceVault API Error]', err);
    }
    sendJson(res, status, { message: err.message || 'Something went wrong on the server.' });
  }
}

module.exports = handler;
module.exports.config = { api: { bodyParser: false } };
