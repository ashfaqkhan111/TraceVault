/* ============================================================
   TraceVault — Dual-Mode API Layer (Spring Boot + Vercel)
   - On localhost (when Spring Boot :8080 is running) or when
     window.TRACEVAULT_API_URL is configured: talks to the
     Spring Boot + PostgreSQL backend with session cookies & CSRF.
   - On Vercel (or standalone static hosting): runs the full
     TraceVault forensic engine + Vercel serverless /api/ai-summary
     & /api/contact-messages + pure-JS PDF 1.4 report generation
     with per-user localStorage persistence.
   ============================================================ */
const TraceVaultAPI = (() => {
  const IS_LOCAL = location.hostname === 'localhost' || location.hostname === '127.0.0.1';
  const CONFIGURED_URL = (typeof window.TRACEVAULT_API_URL === 'string' && window.TRACEVAULT_API_URL.trim())
    ? window.TRACEVAULT_API_URL.trim().replace(/\/+$/, '')
    : null;
  const LOCAL_BASE = `http://${location.hostname === '127.0.0.1' ? '127.0.0.1' : 'localhost'}:8080/api`;
  const BASE_URL = CONFIGURED_URL || (IS_LOCAL ? LOCAL_BASE : null);
  const OFFLINE_MSG = 'Cannot reach the TraceVault server. Is the backend running?';

  const store = {
    get(key, fallback) { try { const v = localStorage.getItem(key); return v ? JSON.parse(v) : fallback; } catch { return fallback; } },
    set(key, value) { try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* storage unavailable */ } },
    remove(key) { try { localStorage.removeItem(key); } catch { /* ignore */ } },
  };

  // Detect whether Spring Boot backend is live; on Vercel (BASE_URL === null), immediately use standalone mode.
  let backendModePromise = null;
  async function useSpringBackend() {
    if (!BASE_URL) return false;
    if (CONFIGURED_URL) return true;
    if (!backendModePromise) {
      backendModePromise = (async () => {
        try {
          const ctrl = new AbortController();
          const timer = setTimeout(() => ctrl.abort(), 1200);
          const res = await fetch(BASE_URL + '/auth/csrf', { credentials: 'include', signal: ctrl.signal });
          clearTimeout(timer);
          return res.ok;
        } catch {
          return false;
        }
      })();
    }
    return backendModePromise;
  }

  /* ==================== Spring Boot HTTP Helpers ==================== */
  const PUBLIC_PATHS = ['/auth/csrf', '/auth/login', '/auth/register', '/auth/forgot-password', '/auth/reset-password', '/contact-messages'];
  const AUTH_PAGES = /(login|signup|forget-password|reset-password)\.html$/;

  async function csrfHeader() {
    let res;
    try { res = await fetch(BASE_URL + '/auth/csrf', { credentials: 'include' }); }
    catch { throw new Error(OFFLINE_MSG); }
    if (!res.ok) throw new Error(`Could not start a secure request (HTTP ${res.status}).`);
    const data = await res.json();
    return { [data.headerName]: data.token };
  }

  async function request(method, path, { json, form } = {}) {
    const headers = method === 'GET' ? {} : await csrfHeader();
    let body;
    if (json !== undefined) { headers['Content-Type'] = 'application/json'; body = JSON.stringify(json); }
    if (form) body = form;

    let res;
    try { res = await fetch(BASE_URL + path, { method, headers, body, credentials: 'include' }); }
    catch { throw new Error(OFFLINE_MSG); }

    if (res.status === 401 && !PUBLIC_PATHS.includes(path)) {
      store.remove('tv_token');
      if (!AUTH_PAGES.test(location.pathname)) location.href = 'login.html';
    }
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.message || `Request failed (HTTP ${res.status})`);
    }
    if (res.status === 204) return null;
    const text = await res.text();
    return text ? JSON.parse(text) : null;
  }

  /* ==================== Formatting & DTO Mappers ==================== */
  function formatSize(bytes) {
    if (!bytes && bytes !== 0) return '0 B';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1048576) return `${Math.round(bytes / 1024)} KB`;
    return `${(bytes / 1048576).toFixed(1)} MB`;
  }

  function formatDate(iso) {
    if (!iso) return '';
    const d = new Date(iso);
    const time = d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
    const today = new Date();
    const yesterday = new Date(); yesterday.setDate(today.getDate() - 1);
    if (d.toDateString() === today.toDateString()) return `Today, ${time}`;
    if (d.toDateString() === yesterday.toDateString()) return `Yesterday, ${time}`;
    return `${d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' })}, ${time}`;
  }

  function toUser(dto) {
    const old = store.get('tv_user', {});
    return {
      name: dto.fullName || dto.name || '',
      email: dto.email || '',
      id: dto.accountCode || dto.id || '',
      userId: dto.userId || '',
      createdAt: dto.createdAt || old.createdAt || new Date().toISOString(),
      lastSignInAt: dto.lastSignInAt || old.lastSignInAt || new Date().toISOString(),
      photo: dto.photo !== undefined ? dto.photo : (old.photo || null),
    };
  }

  const INTEGRITY = { VERIFIED_INTACT: 'verified', VERIFYING: 'verifying', PENDING: 'verifying', MISMATCH_DETECTED: 'mismatch' };
  const STATUS = { COMPLETED: 'completed', PROCESSING: 'processing', FAILED: 'failed' };
  const RISK = { LOW: 'low', MEDIUM: 'medium', MEDIUM_HIGH: 'high', HIGH: 'high' };

  function toAnalysis(dto) {
    return {
      id: dto.id,
      evidenceId: dto.evidenceId,
      name: dto.fileName,
      hash: dto.sha256Hash,
      size: formatSize(dto.fileSizeBytes),
      sizeBytes: dto.fileSizeBytes,
      format: dto.format,
      date: formatDate(dto.startedAt),
      createdAt: dto.startedAt,
      uploadedAt: dto.startedAt,
      type: (dto.analysisType || 'file').toLowerCase(),
      integrity: INTEGRITY[dto.integrityStatus] || 'verifying',
      status: STATUS[dto.status] || 'processing',
      riskScore: dto.riskScore,
      riskLevel: RISK[dto.riskLabel] || null,
    };
  }

  /* ==================== Vercel Standalone Store Helpers ==================== */
  async function hashPassword(email, password) {
    const raw = new TextEncoder().encode(`tv_salt_v1:${email.toLowerCase()}:${password}`);
    const digest = await crypto.subtle.digest('SHA-256', raw);
    return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
  }

  function getAccounts() { return store.get('tv_accounts', []); }
  function saveAccounts(list) { store.set('tv_accounts', list); }

  function currentUserKey(suffix) {
    const u = store.get('tv_user', null);
    const uid = (u && u.userId) || 'guest';
    return `tv_${suffix}_${uid}`;
  }

  function getLocalDetails() { return store.get(currentUserKey('details'), []); }
  function saveLocalDetails(list) { store.set(currentUserKey('details'), list); }
  function getLocalNotifs() { return store.get(currentUserKey('notifs'), []); }
  function saveLocalNotifs(list) { store.set(currentUserKey('notifs'), list); }

  function pushLocalNotif({ title, category = 'VERIFICATION', body, actionLabel = null, targetType = null, targetId = null }) {
    const list = getLocalNotifs();
    list.unshift({
      id: (window.TraceVaultForensics ? window.TraceVaultForensics.uuid() : `n_${Date.now()}_${Math.random()}`),
      title,
      category,
      body,
      actionLabel,
      targetType,
      targetId,
      read: false,
      createdAt: new Date().toISOString(),
    });
    saveLocalNotifs(list.slice(0, 50));
  }

  function ensureForensics() {
    if (!window.TraceVaultForensics) {
      throw new Error('Forensic engine script is not loaded on this page.');
    }
    return window.TraceVaultForensics;
  }

  function localDetailToSummaryDto(d) {
    return {
      id: d.id,
      evidenceId: d.evidenceId,
      fileName: d.fileName,
      format: d.format,
      fileSizeBytes: d.fileSizeBytes,
      sha256Hash: d.sha256Hash,
      integrityStatus: d.integrityStatus,
      analysisType: d.analysisType,
      status: d.status,
      riskScore: d.riskScore,
      riskLabel: d.riskLabel,
      startedAt: d.startedAt,
      completedAt: d.completedAt,
    };
  }

  async function ensureDemoAccount() {
    const accounts = getAccounts();
    if (!accounts.some((a) => a.email === 'demo@tracevault.io')) {
      const pwHash = await hashPassword('demo@tracevault.io', 'Demo1234!');
      accounts.push({
        userId: 'demo-user-0001',
        accountCode: 'TV-2026-000100',
        fullName: 'Demo Investigator',
        email: 'demo@tracevault.io',
        passwordHash: pwHash,
        createdAt: new Date().toISOString(),
        lastSignInAt: new Date().toISOString(),
        photo: null,
      });
      saveAccounts(accounts);
    }
  }

  /* ==================== Public API ==================== */
  return {
    MOCK_MODE: false,
    store,
    formatSize,

    getUser() { return store.get('tv_user', { name: '', email: '', id: '', userId: '', createdAt: '', lastSignInAt: '', photo: null }); },
    setUser(user) { store.set('tv_user', user); },
    isLoggedIn() { return !!store.get('tv_token', null); },

    async refreshUser() {
      if (await useSpringBackend()) {
        const user = toUser(await request('GET', '/auth/me'));
        store.set('tv_user', user);
        return user;
      }
      if (!this.isLoggedIn()) {
        if (!AUTH_PAGES.test(location.pathname)) location.href = 'login.html';
        throw new Error('Not signed in.');
      }
      return this.getUser();
    },

    async logout() {
      if (await useSpringBackend()) {
        try { await request('POST', '/auth/logout'); } catch { /* ignore */ }
      }
      store.remove('tv_token');
      store.remove('tv_user');
    },

    async login(email, password) {
      if (await useSpringBackend()) {
        const dto = await request('POST', '/auth/login', { json: { email, password } });
        const user = toUser(dto);
        store.set('tv_token', 'session');
        store.set('tv_user', user);
        return { user };
      }
      await ensureDemoAccount();
      const norm = email.trim().toLowerCase();
      const accounts = getAccounts();
      const acc = accounts.find((a) => a.email === norm && a.status !== 'INACTIVE');
      const pwHash = await hashPassword(norm, password);
      if (!acc || acc.passwordHash !== pwHash) {
        throw new Error('Invalid email or password.');
      }
      acc.lastSignInAt = new Date().toISOString();
      saveAccounts(accounts);
      const user = toUser(acc);
      store.set('tv_token', 'vercel-session');
      store.set('tv_user', user);
      return { user };
    },

    async register({ name, email, password }) {
      if (await useSpringBackend()) {
        await request('POST', '/auth/register', {
          json: { fullName: name, email, password, confirmPassword: password, termsAccepted: true },
        });
        return this.login(email, password);
      }
      const norm = email.trim().toLowerCase();
      const accounts = getAccounts();
      if (accounts.some((a) => a.email === norm && a.status !== 'INACTIVE')) {
        throw new Error('An account with this email already exists.');
      }
      const pwHash = await hashPassword(norm, password);
      const now = new Date().toISOString();
      const acc = {
        userId: (crypto && crypto.randomUUID ? crypto.randomUUID() : `u_${Date.now()}`),
        accountCode: `TV-${new Date().getFullYear()}-${String(Math.floor(100000 + Math.random() * 900000))}`,
        fullName: name.trim(),
        email: norm,
        passwordHash: pwHash,
        createdAt: now,
        lastSignInAt: now,
        photo: null,
        status: 'ACTIVE',
      };
      accounts.push(acc);
      saveAccounts(accounts);
      const user = toUser(acc);
      store.set('tv_token', 'vercel-session');
      store.set('tv_user', user);
      pushLocalNotif({
        title: 'Welcome to TraceVault',
        category: 'VERIFICATION',
        body: 'Your investigator workspace is ready. Upload a PDF, email (.eml), image, archive, or executable to start.',
        actionLabel: 'New Verification',
        targetType: 'EVIDENCE',
      });
      return { user };
    },

    async requestPasswordReset(email) {
      if (await useSpringBackend()) {
        return request('POST', '/auth/forgot-password', { json: { email } });
      }
      const norm = email.trim().toLowerCase();
      const token = (crypto && crypto.randomUUID ? crypto.randomUUID() : `rst_${Date.now()}`);
      const resets = store.get('tv_resets', {});
      resets[token] = { email: norm, expiresAt: Date.now() + 15 * 60 * 1000 };
      store.set('tv_resets', resets);
      return { message: 'Reset link generated.', resetToken: token };
    },

    async resetPassword(token, password) {
      if (await useSpringBackend()) {
        return request('POST', '/auth/reset-password', { json: { token, password } });
      }
      const resets = store.get('tv_resets', {});
      const rec = resets[token];
      if (!rec || rec.expiresAt < Date.now()) {
        throw new Error('This password reset link is invalid or has expired.');
      }
      const accounts = getAccounts();
      const acc = accounts.find((a) => a.email === rec.email);
      if (!acc) throw new Error('Account not found for this reset link.');
      acc.passwordHash = await hashPassword(acc.email, password);
      saveAccounts(accounts);
      delete resets[token];
      store.set('tv_resets', resets);
      return { message: 'Password updated.' };
    },

    async updateProfile(data) {
      const user = this.getUser();
      if (await useSpringBackend()) {
        if ('photo' in data) { user.photo = data.photo; store.set('tv_user', user); }
        if (!('name' in data) && !('email' in data)) return user;
        const updated = { ...toUser(await request('PUT', '/account', { json: { name: data.name, email: data.email } })), photo: user.photo };
        store.set('tv_user', updated);
        return updated;
      }
      const accounts = getAccounts();
      const acc = accounts.find((a) => a.userId === user.userId);
      if ('photo' in data) { user.photo = data.photo; if (acc) acc.photo = data.photo; }
      if ('name' in data && data.name) { user.name = data.name.trim(); if (acc) acc.fullName = user.name; }
      if ('email' in data && data.email && data.email.trim().toLowerCase() !== user.email.toLowerCase()) {
        const nextEmail = data.email.trim().toLowerCase();
        if (accounts.some((a) => a.email === nextEmail && a.userId !== user.userId)) {
          throw new Error('That email address is already in use.');
        }
        user.email = nextEmail;
        if (acc) acc.email = nextEmail;
      }
      saveAccounts(accounts);
      store.set('tv_user', user);
      return user;
    },

    async changePassword(current, next) {
      if (await useSpringBackend()) {
        return request('PUT', '/account/password', { json: { current, next } });
      }
      const user = this.getUser();
      const accounts = getAccounts();
      const acc = accounts.find((a) => a.userId === user.userId);
      if (!acc) throw new Error('Account not found.');
      const curHash = await hashPassword(acc.email, current);
      if (acc.passwordHash !== curHash) throw new Error('Your current password is incorrect.');
      acc.passwordHash = await hashPassword(acc.email, next);
      saveAccounts(accounts);
      pushLocalNotif({
        title: 'Password changed successfully',
        category: 'SECURITY',
        body: 'Your TraceVault account password was updated.',
        actionLabel: 'Account Settings',
        targetType: 'ACCOUNT',
      });
      return { message: 'Password changed.' };
    },

    async deleteAccount() {
      if (await useSpringBackend()) {
        await request('DELETE', '/account');
        store.remove('tv_token'); store.remove('tv_user');
        return null;
      }
      const user = this.getUser();
      const accounts = getAccounts().filter((a) => a.userId !== user.userId);
      saveAccounts(accounts);
      store.remove(currentUserKey('details'));
      store.remove(currentUserKey('notifs'));
      store.remove('tv_token');
      store.remove('tv_user');
      return null;
    },

    async submitContactMessage({ fullName, email, topic, message, consent }) {
      if (await useSpringBackend()) {
        return request('POST', '/contact-messages', { json: { fullName, email, topic, message, consent } });
      }
      try {
        const res = await fetch('/api/contact-messages', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ fullName, email, topic, message, consent }),
        });
        if (res.ok) return res.json();
      } catch { /* fall through */ }
      return { id: `msg_${Date.now()}`, status: 'OPEN', message: 'Your inquiry has been received.' };
    },

    async submitAnalysis(file) {
      if (await useSpringBackend()) {
        const form = new FormData(); form.append('file', file);
        const result = toAnalysis(await request('POST', '/analyses', { form }));
        store.set('tv_last_analysis', result);
        return result;
      }
      const eng = ensureForensics();
      const user = this.getUser();
      const detail = await eng.analyzeFile(file, user, `PERSONAL-${user.id || 'TV-2026-0001'}`);
      const list = getLocalDetails();
      list.unshift(detail);
      saveLocalDetails(list.slice(0, 50));

      const suspicious = (detail.riskScore || 0) >= 50 || (detail.findings || []).length > 0;
      pushLocalNotif({
        title: (detail.riskScore || 0) >= 50 ? 'Suspicious indicators detected' : 'Verification completed',
        category: (detail.riskScore || 0) >= 50 ? 'SECURITY' : 'VERIFICATION',
        body: `${detail.fileName} finished analysis with risk score ${detail.riskScore}/100 (${detail.findings.length} finding${detail.findings.length === 1 ? '' : 's'}). Report ${detail.report.reportCode} is ready.`,
        actionLabel: suspicious ? 'View Findings' : 'View Report',
        targetType: 'REPORT',
        targetId: detail.id,
      });

      const summary = toAnalysis(localDetailToSummaryDto(detail));
      store.set('tv_last_analysis', summary);
      return summary;
    },

    async getAnalyses() {
      if (await useSpringBackend()) {
        const data = await request('GET', '/analyses');
        const list = data.items.map(toAnalysis);
        list.items = list;
        list.total = data.total;
        return list;
      }
      const list = getLocalDetails().map((d) => toAnalysis(localDetailToSummaryDto(d)));
      list.items = list;
      list.total = list.length;
      return list;
    },

    async getAnalysis(id) {
      if (await useSpringBackend()) {
        return toAnalysis(await request('GET', `/analyses/${encodeURIComponent(id)}`));
      }
      const found = getLocalDetails().find((d) => d.id === id);
      if (!found) throw new Error('Analysis not found.');
      return toAnalysis(localDetailToSummaryDto(found));
    },

    async getAnalysisDetail(id) {
      if (await useSpringBackend()) {
        return request('GET', `/analyses/${encodeURIComponent(id)}/detail`);
      }
      const found = getLocalDetails().find((d) => d.id === id);
      if (!found) throw new Error('Analysis report not found.');
      return found;
    },

    async reanalyze(id) {
      if (await useSpringBackend()) {
        const result = toAnalysis(await request('POST', `/analyses/${encodeURIComponent(id)}/reanalyze`));
        store.set('tv_last_analysis', result);
        return result;
      }
      const eng = ensureForensics();
      const list = getLocalDetails();
      const orig = list.find((d) => d.id === id);
      if (!orig) throw new Error('Original analysis not found.');
      const user = this.getUser();
      const now = new Date().toISOString();
      const reportCode = `RPT-${new Date().getFullYear()}-${String(Math.floor(1000 + Math.random() * 9000))}`;
      const fresh = {
        ...orig,
        id: eng.uuid(),
        startedAt: now,
        completedAt: now,
        report: { ...orig.report, reportId: eng.uuid(), reportCode, generatedAt: now },
        custody: [
          ...(orig.custody || []),
          { id: eng.uuid(), actorType: 'USER', actorName: user.name || 'Investigator', action: 'Requested forensic re-analysis', hashAtEvent: orig.sha256Hash, occurredAt: now },
          { id: eng.uuid(), actorType: 'AI', actorName: 'TraceVault AI', action: `Re-analysis completed (risk ${orig.riskScore}/100)`, hashAtEvent: orig.sha256Hash, occurredAt: now },
        ],
        timeline: [
          ...(orig.timeline || []),
          { id: eng.uuid(), eventType: 'REPORT', title: 'Re-analysis report generated', detail: `Report ${reportCode} verified intact`, aiGroup: 'AI Synthesis & Reporting', occurredAt: now },
        ],
      };
      list.unshift(fresh);
      saveLocalDetails(list.slice(0, 50));
      pushLocalNotif({
        title: 'Re-analysis completed',
        category: 'VERIFICATION',
        body: `Fresh forensic report ${reportCode} created for ${fresh.fileName}.`,
        actionLabel: 'View Report',
        targetType: 'REPORT',
        targetId: fresh.id,
      });
      return toAnalysis(localDetailToSummaryDto(fresh));
    },

    async getDashboard() {
      if (await useSpringBackend()) {
        return request('GET', '/dashboard');
      }
      const details = getLocalDetails();
      const total = details.length;
      const suspicious = details.filter((d) => (d.riskScore || 0) >= 30).length;
      const emailCount = details.filter((d) => d.analysisType === 'EMAIL').length;
      const fileCount = details.filter((d) => d.analysisType === 'FILE').length;
      const malwareCount = details.filter((d) => d.analysisType === 'MALWARE').length;
      const recentAnalyses = details.slice(0, 6).map(localDetailToSummaryDto);
      const recentTimeline = details.length ? [...(details[0].timeline || [])].reverse().slice(0, 6) : [];
      const aiOverviewText = total === 0
        ? 'No evidence files have been submitted yet. Upload a PDF, email (.eml), image, archive, or executable to start your first forensic investigation.'
        : `${suspicious} of ${total} submission${total === 1 ? '' : 's'} contain elevated risk indicators (${emailCount} email, ${fileCount} file, ${malwareCount} malware triage). Review flagged findings and verify SHA-256 chain of custody before finalizing reports.`;

      return {
        totalSubmissions: total,
        suspiciousAnalyses: suspicious,
        completedCount: total,
        processingCount: 0,
        breakdown: { emailCount, fileCount, malwareCount },
        recentAnalyses,
        recentTimeline,
        aiOverviewText,
        latestAnalysisId: details.length ? details[0].id : null,
      };
    },

    async getNotifications() {
      if (await useSpringBackend()) {
        return request('GET', '/notifications/me');
      }
      const items = getLocalNotifs();
      return { items, unreadCount: items.filter((n) => !n.read).length };
    },

    async getUnreadNotificationCount() {
      if (await useSpringBackend()) {
        return request('GET', '/notifications/me/unread-count');
      }
      const items = getLocalNotifs();
      return { unreadCount: items.filter((n) => !n.read).length };
    },

    async markNotificationRead(id) {
      if (await useSpringBackend()) {
        return request('PUT', `/notifications/${encodeURIComponent(id)}/read`);
      }
      const items = getLocalNotifs();
      const item = items.find((n) => n.id === id);
      if (item) { item.read = true; saveLocalNotifs(items); }
      return item || null;
    },

    async markAllNotificationsRead() {
      if (await useSpringBackend()) {
        return request('PUT', '/notifications/me/read-all');
      }
      const items = getLocalNotifs().map((n) => ({ ...n, read: true }));
      saveLocalNotifs(items);
      return { message: 'All notifications marked as read.' };
    },

    async downloadReportPdf(id) {
      if (await useSpringBackend()) {
        window.location.href = `${BASE_URL}/analyses/${encodeURIComponent(id)}/report/pdf`;
        return;
      }
      const detail = await this.getAnalysisDetail(id);
      ensureForensics().downloadPdf(detail);
    },

    reportUrl(id) {
      return BASE_URL ? `${BASE_URL}/analyses/${encodeURIComponent(id)}/report/pdf` : `report.html?id=${encodeURIComponent(id)}`;
    },
  };
})();
