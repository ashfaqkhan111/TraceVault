/* ============================================================
   TraceVault — Shared behaviour for signed-in pages
   ============================================================ */
(() => {
  // When the real backend is live, send signed-out visitors to the login page.
  if (!TraceVaultAPI.MOCK_MODE && !TraceVaultAPI.isLoggedIn()) {
    window.location.href = 'login.html';
    return;
  }
  // Double-check with the backend that the session is still valid
  // (if it expired, the API layer sends the user to login.html).
  if (!TraceVaultAPI.MOCK_MODE) TraceVaultAPI.refreshUser().catch(() => {});

  // Show the signed-in user everywhere it appears.
  const user = TraceVaultAPI.getUser();
  const initials = (user.name || '?').split(/\s+/).filter(Boolean).slice(0, 2).map((w) => w[0].toUpperCase()).join('');
  document.querySelectorAll('[data-user-name]').forEach((el) => { el.textContent = user.name; });
  document.querySelectorAll('[data-user-email]').forEach((el) => { el.textContent = user.email; });
  document.querySelectorAll('[data-user-initials]').forEach((el) => {
    el.textContent = initials;
    if (user.photo) { const img = document.createElement('img'); img.src = user.photo; img.alt = ''; el.textContent = ''; el.appendChild(img); }
  });

  // Unread dot on the bell (sync with backend).
  const setUnreadDot = (count) => {
    TraceVaultAPI.store.set('tv_unread', count);
    document.querySelectorAll('[data-unread-dot]').forEach((d) => { d.hidden = !count; });
  };
  setUnreadDot(TraceVaultAPI.store.get('tv_unread', 0));
  if (!TraceVaultAPI.MOCK_MODE) {
    TraceVaultAPI.getUnreadNotificationCount()
      .then((res) => setUnreadDot(res && typeof res.unreadCount === 'number' ? res.unreadCount : 0))
      .catch(() => {});
  }

  // Mobile sidebar.
  const sidebar = document.getElementById('sidebar');
  const scrim = document.querySelector('.sidebar__scrim');
  const setOpen = (open) => { sidebar.classList.toggle('is-open', open); scrim.classList.toggle('is-open', open); };
  document.querySelectorAll('[data-sidebar-open]').forEach((b) => b.addEventListener('click', () => setOpen(true)));
  scrim && scrim.addEventListener('click', () => setOpen(false));

  // Log out buttons.
  document.querySelectorAll('[data-logout]').forEach((b) => b.addEventListener('click', async () => {
    await TraceVaultAPI.logout();
    window.location.href = 'login.html';
  }));

  window.TV_USER_INITIALS = initials;
})();
