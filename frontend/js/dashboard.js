/* ============================================================
   TraceVault — Live Dashboard
   Populates stats, recent verifications, module breakdown,
   investigation timeline, AI overview, and integrity status.
   ============================================================ */
(async () => {
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const svg = (p) => `<svg class="ic" viewBox="0 0 24 24" aria-hidden="true">${p}</svg>`;

  const ICONS = {
    check: svg('<circle cx="12" cy="12" r="10"/><path d="m9 12 2 2 4-4"/>'),
    loader: svg('<path d="M21 12a9 9 0 1 1-6.219-8.56"/>'),
    alert: svg('<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/>'),
    download: svg('<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 10 5 5 5-5"/><path d="M12 15V3"/>'),
    eye: svg('<path d="M2.06 12.35a1 1 0 0 1 0-.7 10.75 10.75 0 0 1 19.88 0 1 1 0 0 1 0 .7 10.75 10.75 0 0 1-19.88 0"/><circle cx="12" cy="12" r="3"/>'),
    clock: svg('<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>'),
    upload: svg('<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m17 8-5-5-5 5"/><path d="M12 3v12"/>'),
    hash: svg('<path d="M4 9h16"/><path d="M4 15h16"/><path d="M10 3 8 21"/><path d="m16 3-2 18"/>'),
    doc: svg('<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/>'),
    spark: svg('<path d="M9.94 15.5A2 2 0 0 0 8.5 14.06l-6.14-1.58a.5.5 0 0 1 0-.96L8.5 9.94A2 2 0 0 0 9.94 8.5l1.58-6.14a.5.5 0 0 1 .96 0L14.06 8.5A2 2 0 0 0 15.5 9.94l6.14 1.58a.5.5 0 0 1 0 .96L15.5 14.06a2 2 0 0 0-1.44 1.44l-1.58 6.14a.5.5 0 0 1-.96 0z"/>'),
  };

  function fmtDate(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
  }

  function shortHash(h) {
    if (!h || h.length < 14) return h || '—';
    return `${h.slice(0, 6)}…${h.slice(-4)}`;
  }

  function statusBadge(status) {
    if (status === 'COMPLETED') return `<span class="badge badge--green">${ICONS.check}Completed</span>`;
    if (status === 'FAILED') return `<span class="badge badge--red">${ICONS.alert}Failed</span>`;
    return `<span class="badge badge--yellow">${ICONS.loader}Processing</span>`;
  }

  function integrityBadge(st) {
    if (st === 'VERIFIED_INTACT') return '<span class="badge badge--green">Verified</span>';
    if (st === 'MISMATCH_DETECTED') return '<span class="badge badge--red">Mismatch</span>';
    return '<span class="badge badge--yellow">Pending</span>';
  }

  function timelineIcon(type) {
    if (type === 'UPLOAD') return { cls: '', icon: ICONS.upload };
    if (type === 'HASH') return { cls: '', icon: ICONS.hash };
    if (type === 'METADATA') return { cls: ' tile--yellow', icon: ICONS.doc };
    if (type === 'TRIAGE') return { cls: ' tile--yellow', icon: ICONS.alert };
    if (type === 'REPORT') return { cls: '', icon: ICONS.spark };
    return { cls: '', icon: ICONS.check };
  }

  try {
    await window.TV_AUTH_READY;
    const data = await TraceVaultAPI.getDashboard();

    // 1. Stat cards
    const totalEl = document.querySelector('[data-stat="total"]');
    const suspEl = document.querySelector('[data-stat="suspicious"]');
    if (totalEl) totalEl.textContent = data.totalSubmissions ?? 0;
    if (suspEl) suspEl.textContent = data.suspiciousAnalyses ?? 0;

    // 2. Breakdown cards
    const bk = data.breakdown || { emailCount: 0, fileCount: 0, malwareCount: 0 };
    const denom = Math.max(1, data.totalSubmissions || 0);
    const setBk = (key, val) => {
      const n = document.querySelector(`[data-bk="${key}"]`);
      const b = document.querySelector(`[data-bk-bar="${key}"]`);
      if (n) n.textContent = val;
      if (b) b.style.width = `${Math.round((val / denom) * 100)}%`;
    };
    setBk('email', bk.emailCount || 0);
    setBk('file', bk.fileCount || 0);
    setBk('malware', bk.malwareCount || 0);

    // 3. Recent Verifications table
    const tbody = document.querySelector('[data-recent-body]');
    const recent = data.recentAnalyses || [];
    if (tbody) {
      if (!recent.length) {
        tbody.innerHTML = '<tr><td colspan="4" class="muted">No evidence uploaded yet. <a href="new-verification.html" style="color:var(--tv-green);font-weight:600">Start your first verification &rarr;</a></td></tr>';
      } else {
        tbody.innerHTML = recent.map((a) => {
          const action = a.status === 'COMPLETED'
            ? `<a href="report.html?id=${encodeURIComponent(a.id)}" class="row-action">${ICONS.eye}View Report</a>`
            : `<a href="history.html" class="row-action row-action--yellow">${ICONS.clock}View Status</a>`;
          return `<tr>
            <td><a href="report.html?id=${encodeURIComponent(a.id)}" style="font-weight:600;color:inherit;text-decoration:none">${esc(a.fileName)}</a></td>
            <td>${statusBadge(a.status)}</td>
            <td class="muted">${esc(fmtDate(a.startedAt))}</td>
            <td>${action}</td>
          </tr>`;
        }).join('');
      }
    }

    // 4. Investigation Timeline
    const tl = document.querySelector('[data-dash-timeline]');
    const timeline = data.recentTimeline || [];
    if (tl) {
      if (!timeline.length) {
        tl.innerHTML = `<li><span class="tile tile--32">${ICONS.upload}</span><div><strong>No timeline events yet</strong><span>Upload digital evidence to generate an AI-organized investigation timeline.</span></div></li>`;
      } else {
        tl.innerHTML = timeline.map((ev) => {
          const ic = timelineIcon(ev.eventType);
          const groupTag = ev.aiGroup ? ` &middot; ${esc(ev.aiGroup)}` : '';
          return `<li><span class="tile tile--32${ic.cls}">${ic.icon}</span><div><strong>${esc(ev.title)}</strong><span>${esc(ev.detail || '')}${groupTag} &middot; ${esc(fmtDate(ev.occurredAt))}</span></div></li>`;
        }).join('');
      }
    }

    // 5. AI Overview & latest report link
    const aiEl = document.querySelector('[data-ai-overview]');
    if (aiEl && data.aiOverviewText) aiEl.textContent = data.aiOverviewText;

    const reportBtn = document.querySelector('[data-dash-report-btn]');
    const tlLink = document.querySelector('[data-timeline-link]');
    if (data.latestAnalysisId) {
      if (reportBtn) {
        reportBtn.href = `report.html?id=${encodeURIComponent(data.latestAnalysisId)}`;
        reportBtn.addEventListener('click', async (e) => {
          e.preventDefault();
          try { await TraceVaultAPI.downloadReportPdf(data.latestAnalysisId); }
          catch (err) { UI.toast(err.message || 'Could not download PDF.', 'error'); }
        });
      }
      if (tlLink) tlLink.href = `report.html?id=${encodeURIComponent(data.latestAnalysisId)}#timeline`;
    } else if (reportBtn) {
      reportBtn.href = 'new-verification.html';
      reportBtn.lastChild.textContent = 'Start New Verification';
    }

    // 6. Evidence Integrity card
    const intEl = document.querySelector('[data-dash-integrity]');
    if (intEl) {
      if (!recent.length) {
        intEl.innerHTML = '<li><div><strong>No files registered</strong><small>Upload evidence to seal SHA-256 hashes</small></div></li>';
      } else {
        intEl.innerHTML = recent.slice(0, 4).map((a) => `
          <li>
            <div>
              <strong>${esc(a.fileName)}</strong>
              <small>SHA-256 &middot; ${esc(shortHash(a.sha256Hash))}</small>
            </div>
            ${integrityBadge(a.integrityStatus)}
          </li>`).join('');
      }
    }
  } catch (err) {
    const tbody = document.querySelector('[data-recent-body]');
    if (tbody) tbody.innerHTML = `<tr><td colspan="4" class="muted">${esc(err.message || 'Unable to load dashboard from server.')}</td></tr>`;
    const tl = document.querySelector('[data-dash-timeline]');
    if (tl) tl.innerHTML = `<li><span class="tile tile--32 tile--yellow">${ICONS.alert}</span><div><strong>Connection error</strong><span>${esc(err.message || 'Backend or database is unreachable.')}</span></div></li>`;
    const aiEl = document.querySelector('[data-ai-overview]');
    if (aiEl) aiEl.textContent = err.message || 'Unable to connect to the TraceVault backend.';
    const intEl = document.querySelector('[data-dash-integrity]');
    if (intEl) intEl.innerHTML = '<li><div><strong>Unavailable</strong><small>Backend connection required</small></div></li>';
  }
})();
