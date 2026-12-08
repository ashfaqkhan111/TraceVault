/* ============================================================
   TraceVault — Live Notifications
   Loads notifications from /api/notifications/me and persists
   read state back to the backend.
   ============================================================ */
(async () => {
  const list = document.getElementById('notifList');
  const tabs = document.querySelector('.tabs');
  const countEl = document.querySelector('[data-unread-count]');
  const markAllBtn = document.getElementById('markAll');
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const svg = (p) => `<svg class="ic" viewBox="0 0 24 24" aria-hidden="true">${p}</svg>`;

  const ICONS = {
    verification: svg('<circle cx="12" cy="12" r="10"/><path d="m9 12 2 2 4-4"/>'),
    security: svg('<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/>'),
    email: svg('<rect x="2" y="4" width="20" height="16" rx="2"/><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/>'),
  };

  let allItems = [];
  let tab = 'all';

  function dayBucket(iso) {
    const d = new Date(iso);
    const today = new Date();
    const yesterday = new Date(); yesterday.setDate(today.getDate() - 1);
    if (d.toDateString() === today.toDateString()) return 'Today';
    if (d.toDateString() === yesterday.toDateString()) return 'Yesterday';
    return 'Earlier';
  }

  function relTime(iso) {
    if (!iso) return '';
    const diffMin = Math.floor((Date.now() - new Date(iso).getTime()) / 60000);
    if (diffMin < 1) return 'Just now';
    if (diffMin < 60) return `${diffMin} min ago`;
    const h = Math.floor(diffMin / 60);
    if (h < 24) return `${h} hr ago`;
    return new Date(iso).toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
  }

  function targetHref(n) {
    if (n.targetType === 'REPORT' && n.targetId) return `report.html?id=${encodeURIComponent(n.targetId)}`;
    if (n.targetType === 'ACCOUNT') return 'settings.html';
    return 'history.html';
  }

  function syncBadge() {
    const unread = allItems.filter((n) => !n.read).length;
    if (countEl) { countEl.textContent = unread; countEl.hidden = !unread; }
    TraceVaultAPI.store.set('tv_unread', unread);
    document.querySelectorAll('[data-unread-dot]').forEach((d) => { d.hidden = !unread; });
  }

  function render() {
    const filtered = allItems.filter((n) => {
      const cat = (n.category || 'VERIFICATION').toLowerCase();
      if (tab === 'all') return true;
      if (tab === 'unread') return !n.read;
      if (tab === 'read') return n.read;
      return cat === tab;
    });

    if (!filtered.length) {
      list.innerHTML = '<p class="empty-state" id="notifEmpty">You\'re all caught up.</p>';
      syncBadge();
      return;
    }

    const groups = { Today: [], Yesterday: [], Earlier: [] };
    filtered.forEach((n) => groups[dayBucket(n.createdAt)].push(n));

    let html = '';
    for (const label of ['Today', 'Yesterday', 'Earlier']) {
      if (!groups[label].length) continue;
      html += `<p class="notif-group" data-group>${label}</p>`;
      html += groups[label].map((n) => {
        const cat = (n.category || 'VERIFICATION').toLowerCase();
        const warn = cat === 'security';
        const icon = ICONS[cat] || ICONS.verification;
        const action = n.actionLabel
          ? `<a href="${targetHref(n)}" class="${warn ? 'is-yellow' : ''}">${esc(n.actionLabel)}</a>`
          : '';
        return `<div class="notif${n.read ? '' : ' is-unread'}" data-id="${esc(n.id)}" data-type="${esc(cat)}">
          <span class="tile${warn ? ' tile--yellow' : ''}">${icon}</span>
          <div><strong>${esc(n.title)}</strong><small>${esc(n.body)}</small></div>
          <div class="notif__meta"><time>${esc(relTime(n.createdAt))}</time>${action}</div>
        </div>`;
      }).join('');
    }
    list.innerHTML = html;
    syncBadge();
  }

  tabs && tabs.addEventListener('click', (e) => {
    const b = e.target.closest('button'); if (!b) return;
    tab = b.dataset.tab;
    tabs.querySelectorAll('button').forEach((x) => { x.classList.toggle('is-active', x === b); x.setAttribute('aria-selected', x === b); });
    render();
  });

  list && list.addEventListener('click', async (e) => {
    const row = e.target.closest('.notif');
    if (!row || !row.classList.contains('is-unread')) return;
    const id = row.dataset.id;
    const item = allItems.find((n) => n.id === id);
    if (item) {
      item.read = true;
      row.classList.remove('is-unread');
      syncBadge();
      TraceVaultAPI.markNotificationRead(id).catch(() => {});
    }
  });

  markAllBtn && markAllBtn.addEventListener('click', async () => {
    allItems.forEach((n) => { n.read = true; });
    render();
    try {
      await TraceVaultAPI.markAllNotificationsRead();
      UI.toast('All notifications marked as read.');
    } catch (err) {
      UI.toast(err.message || 'Could not update notifications.', 'error');
    }
  });

  try {
    list.innerHTML = '<p class="empty-state">Loading notifications…</p>';
    const res = await TraceVaultAPI.getNotifications();
    allItems = (res && res.items) || [];
    render();
  } catch (err) {
    list.innerHTML = '<p class="empty-state">Could not load notifications.</p>';
    UI.toast(err.message || 'Could not load notifications.', 'error');
  }
})();
