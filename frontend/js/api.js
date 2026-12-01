/* ============================================================
   TraceVault — API layer
   All backend calls go through here. Talks to the Spring Boot
   backend on port 8080 using a session cookie + CSRF token.
   ============================================================ */
const TraceVaultAPI = (() => {
  // Use the same host name as the page (localhost or 127.0.0.1), so the
  // browser treats frontend and backend as the same site and keeps the login cookie.
  const API_HOST = location.hostname === '127.0.0.1' ? '127.0.0.1' : 'localhost';
  const BASE_URL = `http://${API_HOST}:8080/api`;
  const MOCK_MODE = false;
  const OFFLINE_MSG = 'Cannot reach the TraceVault server. Is the backend running?';

  const store = {
    get(key, fallback) { try { const v = localStorage.getItem(key); return v ? JSON.parse(v) : fallback; } catch { return fallback; } },
    set(key, value) { try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* storage unavailable */ } },
    remove(key) { try { localStorage.removeItem(key); } catch { /* ignore */ } },
  };

  // Calls that are allowed while signed out (a 401 there is just a wrong password, etc.).
  const PUBLIC_PATHS = ['/auth/csrf', '/auth/login', '/auth/register', '/auth/forgot-password', '/auth/reset-password'];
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
    if (form) body = form; // the browser sets the multipart Content-Type itself

    let res;
    try { res = await fetch(BASE_URL + path, { method, headers, body, credentials: 'include' }); }
    catch { throw new Error(OFFLINE_MSG); }

    if (res.status === 401 && !PUBLIC_PATHS.includes(path)) {
      // Session expired or never signed in: back to the login page.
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

  function formatSize(bytes) {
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

  /* ---------- Backend JSON -> the shape the pages already use ---------- */
  function toUser(dto) {
    const old = store.get('tv_user', {});
    return { name: dto.fullName, email: dto.email, id: dto.accountCode, userId: dto.userId, photo: old.photo || null };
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

  return {
    MOCK_MODE, store, formatSize,

    getUser() { return store.get('tv_user', { name: '', email: '', id: '', photo: null }); },
    setUser(user) { store.set('tv_user', user); },
    isLoggedIn() { return !!store.get('tv_token', null); },

    /** Asks the backend who is signed in; sends you to login if the session is gone. */
    async refreshUser() {
      const user = toUser(await request('GET', '/auth/me'));
      store.set('tv_user', user);
      return user;
    },

    async logout() {
      try { await request('POST', '/auth/logout'); } catch { /* already signed out */ }
      store.remove('tv_token');
      store.remove('tv_user');
    },

    async login(email, password) {
      const dto = await request('POST', '/auth/login', { json: { email, password } });
      const user = toUser(dto);
      store.set('tv_token', 'session'); // just a flag: the real login lives in the session cookie
      store.set('tv_user', user);
      return { user };
    },
    async register({ name, email, password }) {
      // The signup form already checked "confirm password" and the terms checkbox.
      await request('POST', '/auth/register', {
        json: { fullName: name, email, password, confirmPassword: password, termsAccepted: true },
      });
      return this.login(email, password);
    },
    async requestPasswordReset(email) {
      return request('POST', '/auth/forgot-password', { json: { email } });
    },
    async resetPassword(token, password) {
      return request('POST', '/auth/reset-password', { json: { token, password } });
    },

    async updateProfile(data) {
      const user = this.getUser();
      // The profile photo is only kept in this browser for now (no backend column yet).
      if ('photo' in data) { user.photo = data.photo; store.set('tv_user', user); }
      if (!('name' in data) && !('email' in data)) return user;
      const updated = { ...toUser(await request('PUT', '/account', { json: { name: data.name, email: data.email } })), photo: user.photo };
      store.set('tv_user', updated);
      return updated;
    },
    async changePassword(current, next) {
      return request('PUT', '/account/password', { json: { current, next } });
    },
    async deleteAccount() {
      await request('DELETE', '/account');
      store.remove('tv_token'); store.remove('tv_user');
      return null;
    },

    async submitAnalysis(file) {
      const form = new FormData(); form.append('file', file);
      const result = toAnalysis(await request('POST', '/analyses', { form }));
      store.set('tv_last_analysis', result);
      return result;
    },
    /** Returns an array (for the dashboard) that also has .items and .total (for the history page). */
    async getAnalyses() {
      const data = await request('GET', '/analyses');
      const list = data.items.map(toAnalysis);
      list.items = list;
      list.total = data.total;
      return list;
    },
    async getAnalysis(id) {
      return toAnalysis(await request('GET', `/analyses/${encodeURIComponent(id)}`));
    },
    reportUrl(id) { return `${BASE_URL}/analyses/${id}/report`; },
  };
})();
