/* ============================================================
   TraceVault — Strict Authenticated App Shell
   Verifies the active session against GET /api/auth/me on every
   signed-in page. Never trusts localStorage or static defaults.
   ============================================================ */
(() => {
  // Mobile sidebar.
  const sidebar = document.getElementById('sidebar');
  const scrim = document.querySelector('.sidebar__scrim');
  const setOpen = (open) => {
    if (sidebar) sidebar.classList.toggle('is-open', open);
    if (scrim) scrim.classList.toggle('is-open', open);
  };
  document.querySelectorAll('[data-sidebar-open]').forEach((b) => b.addEventListener('click', () => setOpen(true)));
  scrim && scrim.addEventListener('click', () => setOpen(false));

  // Log out buttons.
  document.querySelectorAll('[data-logout]').forEach((b) => b.addEventListener('click', async () => {
    await TraceVaultAPI.logout();
    window.location.replace('login.html');
  }));

  function showConnectionError(message) {
    const inner = document.querySelector('.main__inner');
    if (!inner || document.getElementById('tvBackendError')) return;
    const banner = document.createElement('div');
    banner.id = 'tvBackendError';
    banner.setAttribute('role', 'alert');
    banner.style.cssText = 'margin:16px 0;padding:14px 18px;border-radius:10px;background:#FEF2F2;border:1px solid #FECACA;color:#991B1B;font-size:14px;font-weight:500';
    banner.textContent = message;
    const topbar = inner.querySelector('.topbar');
    if (topbar && topbar.nextSibling) inner.insertBefore(banner, topbar.nextSibling);
    else inner.prepend(banner);
  }

  function paintUser(user) {
    const initials = (user.name || '?').split(/\s+/).filter(Boolean).slice(0, 2).map((w) => w[0].toUpperCase()).join('');
    document.querySelectorAll('[data-user-name]').forEach((el) => { el.textContent = user.name; });
    document.querySelectorAll('[data-user-email]').forEach((el) => { el.textContent = user.email; });
    document.querySelectorAll('[data-user-initials]').forEach((el) => {
      el.textContent = initials;
      if (user.photo) {
        const img = document.createElement('img');
        img.src = user.photo;
        img.alt = '';
        el.textContent = '';
        el.appendChild(img);
      }
    });
    window.TV_USER_INITIALS = initials;
  }

  // Strictly verify authenticated user from PostgreSQL/Supabase via Spring Boot.
  window.TV_AUTH_READY = (async () => {
    try {
      const user = await TraceVaultAPI.refreshUser();
      paintUser(user);
      document.body.classList.add('is-authenticated');

      // Sync real unread notification dot from database.
      TraceVaultAPI.getUnreadNotificationCount()
        .then((res) => {
          const count = res && typeof res.unreadCount === 'number' ? res.unreadCount : 0;
          document.querySelectorAll('[data-unread-dot]').forEach((d) => { d.hidden = !count; });
        })
        .catch(() => {});

      return user;
    } catch (err) {
      // 401 already redirects to login.html inside TraceVaultAPI; keep the protected UI hidden.
      if (err && (err.isAuthError || err.status === 401)) {
        throw err;
      }
      // For genuine server/DB outages, reveal the page with a clear connection error.
      document.body.classList.add('is-auth-error');
      showConnectionError(err.message || 'Backend server or database is unavailable.');
      if (window.UI) UI.toast(err.message || 'Backend server unavailable.', 'error');
      throw err;
    }
  })();

  // Re-verify session if restored from browser back/forward cache after logout.
  window.addEventListener('pageshow', (event) => {
    if (!event.persisted) return;
    document.body.classList.remove('is-authenticated', 'is-auth-error');
    TraceVaultAPI.refreshUser()
      .then((user) => {
        paintUser(user);
        document.body.classList.add('is-authenticated');
      })
      .catch((err) => {
        if (err && (err.isAuthError || err.status === 401)) return;
        document.body.classList.add('is-auth-error');
        showConnectionError(err.message || 'Backend server or database is unavailable.');
      });
  });
})();
