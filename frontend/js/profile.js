/* ============================================================
   TraceVault — Profile (backed by live DB user via /api/auth/me)
   ============================================================ */
(async () => {
  let activeUser;
  try { activeUser = await window.TV_AUTH_READY; } catch { return; }

  const user = () => TraceVaultAPI.getUser() || activeUser;
  const initials = () => window.TV_USER_INITIALS || '?';
  let pendingPhoto = null;

  const fmtDate = (iso) => TraceVaultAPI.formatDateOnly(iso);
  const fmtDt = (iso) => TraceVaultAPI.formatDateTime(iso);

  function paintProfileFields(u) {
    document.querySelectorAll('[data-user-id]').forEach((el) => { el.textContent = u.id || '—'; });
    document.querySelectorAll('[data-user-created]').forEach((el) => { el.textContent = fmtDate(u.createdAt); });
    document.querySelectorAll('[data-user-last-signin]').forEach((el) => { el.textContent = fmtDt(u.lastSignInAt); });
    document.querySelectorAll('[data-user-status]').forEach((el) => {
      const active = !u.accountStatus || u.accountStatus === 'ACTIVE';
      el.className = `badge ${active ? 'badge--green' : 'badge--red'}`;
      el.textContent = active ? 'Active' : u.accountStatus;
    });
    const editIdInput = document.getElementById('editId');
    if (editIdInput) editIdInput.value = u.id || '';
  }

  function paintAvatar(el, photo) {
    el.textContent = '';
    if (photo) { const img = document.createElement('img'); img.src = photo; img.alt = ''; el.appendChild(img); }
    else el.textContent = initials();
  }
  const paintAll = () => document.querySelectorAll('[data-user-initials]').forEach((el) => paintAvatar(el, user().photo));

  paintProfileFields(activeUser);

  // Upload photo
  const input = document.getElementById('photoInput');
  const drop = document.getElementById('photoDrop');
  const preview = document.getElementById('photoPreview');
  function readPhoto(file) {
    if (!file) return;
    if (!/^image\/(png|jpeg)$/.test(file.type)) { UI.toast('Please choose a JPG or PNG image.', 'error'); return; }
    if (file.size > 2 * 1024 * 1024) { UI.toast('That photo is larger than 2 MB.', 'error'); return; }
    const reader = new FileReader();
    reader.onload = () => { pendingPhoto = reader.result; paintAvatar(preview, pendingPhoto); };
    reader.readAsDataURL(file);
  }
  input.addEventListener('change', () => readPhoto(input.files[0]));
  ['dragenter', 'dragover'].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.add('is-over'); }));
  ['dragleave', 'drop'].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.remove('is-over'); }));
  drop.addEventListener('drop', (e) => readPhoto(e.dataTransfer.files[0]));
  document.querySelectorAll('[data-open="photoModal"]').forEach((b) => b.addEventListener('click', () => { pendingPhoto = null; input.value = ''; paintAvatar(preview, user().photo); }));
  const savePhotoBtn = document.getElementById('savePhoto');
  savePhotoBtn.addEventListener('click', async () => {
    if (!pendingPhoto) { UI.toast('Choose a photo first.', 'error'); return; }
    UI.setLoading(savePhotoBtn, true);
    try {
      await TraceVaultAPI.updateProfile({ photo: pendingPhoto });
      paintAll(); UI.closeModal('photoModal'); UI.toast('Profile photo saved.');
    } catch (err) { UI.toast(err.message || 'Could not update photo.', 'error'); }
    finally { UI.setLoading(savePhotoBtn, false); }
  });

  // Delete photo
  const deletePhotoBtn = document.getElementById('confirmDeletePhoto');
  deletePhotoBtn.addEventListener('click', async () => {
    UI.setLoading(deletePhotoBtn, true);
    try {
      await TraceVaultAPI.updateProfile({ photo: null });
      paintAll(); UI.closeModal('deletePhotoModal'); UI.toast('Profile photo removed.');
    } catch (err) { UI.toast(err.message || 'Could not remove photo.', 'error'); }
    finally { UI.setLoading(deletePhotoBtn, false); }
  });

  // Edit profile
  const form = document.getElementById('editForm');
  document.querySelectorAll('[data-open="editModal"]').forEach((b) => b.addEventListener('click', () => {
    UI.clearErrors(form); form.elements.name.value = user().name; form.elements.email.value = user().email;
  }));
  form.addEventListener('submit', async (e) => {
    e.preventDefault(); UI.clearErrors(form);
    const name = form.elements.name.value.trim(); const email = form.elements.email.value.trim();
    let ok = true;
    if (name.length < 2) { UI.setError('fEditName', 'Enter your full name.'); ok = false; }
    if (!UI.isEmail(email)) { UI.setError('fEditEmail', 'Enter a valid email address.'); ok = false; }
    if (!ok) return;
    const btn = form.querySelector('[type=submit]'); UI.setLoading(btn, true);
    try {
      const updated = await TraceVaultAPI.updateProfile({ name, email });
      document.querySelectorAll('[data-user-name]').forEach((el) => { el.textContent = updated.name; });
      document.querySelectorAll('[data-user-email]').forEach((el) => { el.textContent = updated.email; });
      window.TV_USER_INITIALS = updated.name.split(/\s+/).filter(Boolean).slice(0, 2).map((w) => w[0].toUpperCase()).join('');
      paintProfileFields(updated);
      paintAll(); UI.closeModal('editModal'); UI.toast('Profile updated.');
    } catch (err) {
      UI.setError('fEditEmail', err.message || 'Could not update profile.');
    } finally {
      UI.setLoading(btn, false);
    }
  });
})();
