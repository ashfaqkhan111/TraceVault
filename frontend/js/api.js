/* ============================================================
   TraceVault — Strict Backend API Layer (Spring Boot + PostgreSQL)
   Every operation requires the real Spring Boot backend & database.
   No mock mode, no fake demo accounts, no offline fallbacks.
   If the server or database is unreachable, real errors are thrown.
   ============================================================ */
const TraceVaultAPI = (() => {
  const IS_LOCAL = location.hostname === 'localhost' || location.hostname === '127.0.0.1';
  const CONFIGURED = (typeof window.TRACEVAULT_API_URL === 'string' && window.TRACEVAULT_API_URL.trim())
    ? window.TRACEVAULT_API_URL.trim().replace(/\/+$/, '')
    : null;
  const LOCAL_URL = `http://${location.hostname === '127.0.0.1' ? '127.0.0.1' : 'localhost'}:8080/api`;
  const BASE_URL = CONFIGURED || (IS_LOCAL ? LOCAL_URL : '/api');

  const OFFLINE_MSG = `Cannot reach the TraceVault backend (${BASE_URL}). Verify the Spring Boot server and PostgreSQL/Supabase database are running.`;

  const store = {
    get(key, fallback) { try { const v = localStorage.getItem(key); return v ? JSON.parse(v) : fallback; } catch { return fallback; } },
    set(key, value) { try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* ignore */ } },
    remove(key) { try { localStorage.removeItem(key); } catch { /* ignore */ } },
  };

  const PUBLIC_PATHS = ['/auth/csrf', '/auth/login', '/auth/register', '/auth/forgot-password', '/auth/reset-password', '/contact-messages'];
  const AUTH_PAGES = /(login|signup|forget-password|reset-password)\.html$/;

  async function csrfHeader() {
    let res;
    try { res = await fetch(BASE_URL + '/auth/csrf', { credentials: 'include' }); }
    catch { throw new Error(OFFLINE_MSG); }
    const ct = res.headers.get('content-type') || '';
    if (!res.ok || !ct.includes('application/json')) {
      throw new Error(OFFLINE_MSG);
    }
    const data = await res.json();
    if (!data || !data.headerName || !data.token) {
      throw new Error('Invalid CSRF response from backend server.');
    }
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
      store.remove('tv_user');
      store.remove('tv_unread');
      if (!AUTH_PAGES.test(location.pathname)) {
        location.replace('login.html');
      }
      const err = new Error('Authentication required. Please sign in.');
      err.status = 401;
      err.isAuthError = true;
      throw err;
    }

    const ct = res.headers.get('content-type') || '';
    if (!res.ok) {
      let message = `Request failed (HTTP ${res.status})`;
      if (ct.includes('application/json')) {
        const err = await res.json().catch(() => ({}));
        if (err && err.message) message = err.message;
      } else if (res.status === 413) {
        message = 'That file is too large for upload (max 4 MB on Vercel).';
      } else if (res.status === 404 || res.status === 502 || res.status === 503 || res.status === 504) {
        message = OFFLINE_MSG;
      }
      throw new Error(message);
    }

    if (res.status === 204) return null;
    if (!ct.includes('application/json')) {
      throw new Error(OFFLINE_MSG);
    }
    const text = await res.text();
    return text ? JSON.parse(text) : null;
  }

  function formatSize(bytes) {
    if (!bytes && bytes !== 0) return '0 B';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1048576) return `${Math.round(bytes / 1024)} KB`;
    return `${(bytes / 1048576).toFixed(1)} MB`;
  }

  const TIMEZONE = (typeof window.TRACEVAULT_TIMEZONE === 'string' && window.TRACEVAULT_TIMEZONE.trim())
    ? window.TRACEVAULT_TIMEZONE.trim()
    : 'Asia/Tokyo';
  const TIMEZONE_LABEL = TIMEZONE === 'Asia/Tokyo' ? 'JST' : TIMEZONE;

  function dateKey(input) {
    const d = input instanceof Date ? input : new Date(input);
    if (Number.isNaN(d.getTime())) return '';
    return new Intl.DateTimeFormat('en-CA', {
      timeZone: TIMEZONE,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
    }).format(d);
  }

  function dayBucket(iso) {
    if (!iso) return 'Earlier';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return 'Earlier';
    const now = Date.now();
    const targetKey = dateKey(d);
    if (targetKey === dateKey(new Date(now))) return 'Today';
    if (targetKey === dateKey(new Date(now - 86400000))) return 'Yesterday';
    return 'Earlier';
  }

  function formatDateOnly(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '—';
    return d.toLocaleDateString('en-US', {
      timeZone: TIMEZONE,
      month: 'short',
      day: 'numeric',
      year: 'numeric',
    });
  }

  function formatDateTime(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '—';
    return `${d.toLocaleString('en-US', {
      timeZone: TIMEZONE,
      month: 'short',
      day: 'numeric',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      hourCycle: 'h23',
    })} ${TIMEZONE_LABEL}`;
  }

  function formatTimeShort(iso) {
    if (!iso) return '';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '';
    return `${d.toLocaleString('en-US', {
      timeZone: TIMEZONE,
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      hourCycle: 'h23',
    })} ${TIMEZONE_LABEL}`;
  }

  function formatDate(iso) {
    if (!iso) return '';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '';
    const time = d.toLocaleTimeString('en-US', {
      timeZone: TIMEZONE,
      hour: '2-digit',
      minute: '2-digit',
      hourCycle: 'h23',
    });
    const bucket = dayBucket(d);
    if (bucket === 'Today') return `Today, ${time} ${TIMEZONE_LABEL}`;
    if (bucket === 'Yesterday') return `Yesterday, ${time} ${TIMEZONE_LABEL}`;
    const day = d.toLocaleDateString('en-US', {
      timeZone: TIMEZONE,
      month: 'short',
      day: 'numeric',
    });
    return `${day}, ${time} ${TIMEZONE_LABEL}`;
  }

  function toUser(dto) {
    return {
      name: dto.fullName,
      email: dto.email,
      id: dto.accountCode,
      userId: dto.userId,
      accountStatus: dto.accountStatus,
      createdAt: dto.createdAt || null,
      lastSignInAt: dto.lastSignInAt || null,
      photo: dto.profilePhoto || null,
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

  let currentUser = null;

  return {
    BASE_URL,
    TIMEZONE,
    store,
    formatSize,
    dayBucket,
    formatDate,
    formatDateOnly,
    formatDateTime,
    formatTimeShort,

    getUser() { return currentUser; },

    /** Verifies session directly against PostgreSQL via GET /api/auth/me. */
    async refreshUser() {
      const dto = await request('GET', '/auth/me');
      currentUser = toUser(dto);
      return currentUser;
    },

    async logout() {
      try { await request('POST', '/auth/logout'); } finally {
        currentUser = null;
        store.remove('tv_user');
        store.remove('tv_unread');
      }
    },

    async login(email, password) {
      const dto = await request('POST', '/auth/login', { json: { email, password } });
      currentUser = toUser(dto);
      return { user: currentUser };
    },

    async register({ name, email, password }) {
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
      const payload = {};
      if ('name' in data) payload.name = data.name;
      if ('email' in data) payload.email = data.email;
      if ('photo' in data) {
        if (data.photo) {
          payload.photo = data.photo;
        } else {
          payload.photo = null;
          payload.removePhoto = true;
        }
      }
      const dto = await request('PUT', '/account', { json: payload });
      currentUser = toUser(dto);
      if (currentUser.userId) store.remove(`tv_photo_${currentUser.userId}`);
      return currentUser;
    },

    async changePassword(current, next) {
      return request('PUT', '/account/password', { json: { current, next } });
    },

    async getSettings() {
      return request('GET', '/account/settings');
    },

    async updateSettings({ pushEnabled, emailEnabled, verificationUpdates }) {
      return request('PUT', '/account/settings', {
        json: { pushEnabled, emailEnabled, verificationUpdates },
      });
    },

    async deleteAccount() {
      await request('DELETE', '/account');
      if (currentUser && currentUser.userId) store.remove(`tv_photo_${currentUser.userId}`);
      currentUser = null;
      store.remove('tv_user');
      store.remove('tv_unread');
      return null;
    },

    async submitContactMessage({ fullName, email, topic, message, consent }) {
      return request('POST', '/contact-messages', {
        json: { fullName, email, topic, message, consent },
      });
    },

    async submitAnalysis(file) {
      const form = new FormData(); form.append('file', file);
      return toAnalysis(await request('POST', '/analyses', { form }));
    },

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

    async getAnalysisDetail(id) {
      return request('GET', `/analyses/${encodeURIComponent(id)}/detail`);
    },

    async reanalyze(id) {
      return toAnalysis(await request('POST', `/analyses/${encodeURIComponent(id)}/reanalyze`));
    },

    async getDashboard() {
      return request('GET', '/dashboard');
    },

    async getNotifications() {
      return request('GET', '/notifications/me');
    },

    async getUnreadNotificationCount() {
      return request('GET', '/notifications/me/unread-count');
    },

    async markNotificationRead(id) {
      return request('PUT', `/notifications/${encodeURIComponent(id)}/read`);
    },

    async markAllNotificationsRead() {
      return request('PUT', '/notifications/me/read-all');
    },

    async downloadReportPdf(id) {
      const url = `${BASE_URL}/analyses/${encodeURIComponent(id)}/report/pdf`;
      let res;
      try { res = await fetch(url, { credentials: 'include' }); }
      catch { throw new Error(OFFLINE_MSG); }
      if (res.status === 401) {
        location.replace('login.html');
        const err = new Error('Authentication required. Please sign in.');
        err.status = 401;
        err.isAuthError = true;
        throw err;
      }
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.message || `Could not download PDF report (HTTP ${res.status}).`);
      }
      const blob = await res.blob();
      const dlUrl = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = dlUrl;
      const cd = res.headers.get('content-disposition') || '';
      const m = /filename="?([^";]+)"?/i.exec(cd);
      a.download = m ? m[1] : `TraceVault-Report-${id.slice(0, 8)}.pdf`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(dlUrl), 1000);
    },

    reportUrl(id) {
      return `${BASE_URL}/analyses/${encodeURIComponent(id)}/report/pdf`;
    },
  };
})();
