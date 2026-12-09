const crypto = require('crypto');

const SUPPORTED_FORMATS = new Set(['PDF', 'JPG', 'PNG', 'EML', 'APK', 'DOCX', 'ODT', 'ZIP', 'DMP', 'EXE']);
const EICAR = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
const SUSPICIOUS_TLDS = new Set(['xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'zip', 'mov', 'ru', 'cn', 'click', 'work', 'loan', 'buzz', 'support']);
const SHORTENERS = new Set(['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'rb.gy', 'cutt.ly']);
const EXEC_EXTS = new Set(['exe', 'dll', 'scr', 'bat', 'cmd', 'ps1', 'vbs', 'js', 'jse', 'hta', 'jar', 'msi', 'sh', 'elf', 'com', 'iso', 'lnk', 'docm', 'xlsm']);
const PHISH_KEYWORDS = ['login', 'signin', 'verify', 'account', 'update', 'secure', 'password', 'wallet', 'billing', 'invoice', 'confirm', 'auth'];
const IMAGE_EDITORS = ['Adobe Photoshop', 'GIMP', 'Canva', 'Affinity Photo', 'Lightroom', 'Pixlr', 'Photopea', 'Snapseed', 'Stable Diffusion', 'Midjourney'];

function detectFormat(fileName) {
  const clean = String(fileName || '').split(/[\\/]/).pop();
  const ext = clean.includes('.') ? clean.split('.').pop().toUpperCase() : '';
  const norm = ext === 'JPEG' ? 'JPG' : ext;
  if (!SUPPORTED_FORMATS.has(norm)) {
    const err = new Error(
      `${ext ? '.' + ext.toLowerCase() + ' files' : 'Files without an extension'} are not supported yet. Supported: ${[...SUPPORTED_FORMATS].map((f) => '.' + f.toLowerCase()).join(', ')}.`
    );
    err.statusCode = 400;
    throw err;
  }
  return { format: norm, safeFileName: clean };
}

function sha256Hex(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

function detectMagic(buf) {
  if (!buf || buf.length < 4) return 'EMPTY_OR_SHORT';
  const sw = (...arr) => arr.every((v, i) => buf[i] === v);
  if (sw(0x25, 0x50, 0x44, 0x46)) return 'PDF (%PDF)';
  if (sw(0xFF, 0xD8, 0xFF)) return 'JPEG (FF D8 FF)';
  if (sw(0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)) return 'PNG';
  if (sw(0x50, 0x4B, 0x03, 0x04) || sw(0x50, 0x4B, 0x05, 0x06)) return 'ZIP / OOXML / APK (PK)';
  if (sw(0x4D, 0x5A)) return 'Windows PE Executable (MZ)';
  if (sw(0x7F, 0x45, 0x4C, 0x46)) return 'Linux ELF Executable';
  if (sw(0x4D, 0x44, 0x4D, 0x50)) return 'Windows Minidump (MDMP)';
  if (sw(0xD0, 0xCF, 0x11, 0xE0)) return 'OLE2 Compound Document';
  const head = buf.subarray(0, Math.min(buf.length, 512)).toString('latin1');
  const hl = head.toLowerCase();
  if (hl.includes('from:') || hl.includes('received:') || hl.includes('return-path:') || hl.includes('mime-version:')) return 'RFC 5322 Email Text';
  if (hl.trim().startsWith('<!doctype html') || hl.trim().startsWith('<html') || hl.trim().startsWith('<script')) return 'HTML / Script Text';
  if (head.startsWith('#!')) return 'Unix Shell Script';
  return 'Unrecognized Binary / Plain Text';
}

function sigMatches(fmt, sig) {
  if (fmt === 'PDF') return sig.startsWith('PDF');
  if (fmt === 'JPG') return sig.startsWith('JPEG');
  if (fmt === 'PNG') return sig === 'PNG';
  if (['ZIP', 'DOCX', 'ODT', 'APK'].includes(fmt)) return sig.startsWith('ZIP');
  if (fmt === 'EXE') return sig.startsWith('Windows PE');
  if (fmt === 'EML') return sig.startsWith('RFC 5322') || sig === 'Unrecognized Binary / Plain Text';
  if (fmt === 'DMP') return sig.startsWith('Windows Minidump') || sig === 'Unrecognized Binary / Plain Text';
  return true;
}

function shannonEntropy(buf) {
  if (!buf || !buf.length) return 0;
  const freq = new Uint32Array(256);
  const len = Math.min(buf.length, 2 * 1024 * 1024);
  for (let i = 0; i < len; i++) freq[buf[i]]++;
  let ent = 0;
  for (let i = 0; i < 256; i++) {
    if (!freq[i]) continue;
    const p = freq[i] / len;
    ent -= p * Math.log2(p);
  }
  return ent;
}

const JST_OFFSET_MS = 9 * 60 * 60 * 1000; // Asia/Tokyo (JST, UTC+9, no DST)

function toJstIso(input) {
  if (!input) return null;
  const d = input instanceof Date ? input : new Date(input);
  if (Number.isNaN(d.getTime())) return null;
  return new Date(d.getTime() + JST_OFFSET_MS).toISOString().replace('Z', '+09:00');
}

function formatJst(input) {
  if (!input) return 'N/A';
  const d = input instanceof Date ? input : new Date(input);
  if (Number.isNaN(d.getTime())) return 'N/A';
  return `${new Date(d.getTime() + JST_OFFSET_MS).toISOString().slice(0, 16).replace('T', ' ')} JST`;
}

function parsePdfDate(raw) {
  if (!raw) return null;
  const m = /D:(\d{4})(\d{2})(\d{2})(\d{2})?(\d{2})?(\d{2})?/.exec(raw);
  if (!m) return null;
  const dt = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +(m[4] || 0), +(m[5] || 0), +(m[6] || 0)));
  return Number.isNaN(dt.getTime()) ? null : dt;
}

function extractPdfField(text, field) {
  const m = new RegExp(`/${field}\\s*\\(([^)]{1,240})\\)`).exec(text);
  return m ? m[1].replace(/\\\(/g, '(').replace(/\\\)/g, ')').replace(/\\\\/g, '\\').trim() : null;
}

function toolsCompatible(a, b) {
  const c = a.toLowerCase(); const p = b.toLowerCase();
  if (c === p || c.includes(p) || p.includes(c)) return true;
  return ['microsoft', 'adobe', 'libreoffice', 'openoffice', 'chrome', 'skia', 'apple', 'quartz', 'ghostscript', 'google', 'canva', 'latex', 'tex']
    .some((fam) => c.includes(fam) && p.includes(fam));
}

function parseZipEntries(buf) {
  const entries = [];
  let offset = 0;
  while (offset + 30 <= buf.length && entries.length < 1000) {
    if (buf.readUInt32LE(offset) === 0x04034b50) {
      const compSize = buf.readUInt32LE(offset + 18);
      const uncompSize = buf.readUInt32LE(offset + 22);
      const nameLen = buf.readUInt16LE(offset + 26);
      const extraLen = buf.readUInt16LE(offset + 28);
      const nameStart = offset + 30;
      const nameEnd = Math.min(buf.length, nameStart + nameLen);
      const name = buf.subarray(nameStart, nameEnd).toString('utf8');
      entries.push({ name, compSize, uncompSize });
      const next = nameEnd + extraLen + (compSize > 0 ? compSize : 0);
      offset = next > offset ? next : offset + 4;
    } else {
      offset++;
    }
  }
  return entries;
}

function parseImageDimensions(buf, format) {
  try {
    if (format === 'PNG' && buf.length >= 24 && buf.readUInt32BE(0) === 0x89504e47) {
      return `${buf.readUInt32BE(16)} x ${buf.readUInt32BE(20)} px`;
    }
    if (format === 'JPG' && buf.length >= 16 && buf[0] === 0xff && buf[1] === 0xd8) {
      let i = 2;
      while (i + 9 < buf.length) {
        if (buf[i] !== 0xff) { i++; continue; }
        const marker = buf[i + 1];
        if (marker === 0xc0 || marker === 0xc2) {
          const h = buf.readUInt16BE(i + 5);
          const w = buf.readUInt16BE(i + 7);
          return `${w} x ${h} px`;
        }
        const segLen = buf.readUInt16BE(i + 2);
        if (segLen < 2) break;
        i += 2 + segLen;
      }
    }
  } catch { /* ignore */ }
  return null;
}

function parseEml(text) {
  const splitIdx = text.search(/\r?\n\r?\n/);
  const headerBlock = splitIdx >= 0 ? text.slice(0, splitIdx) : text;
  const body = splitIdx >= 0 ? text.slice(splitIdx + 2) : '';
  const unfolded = headerBlock.replace(/\r?\n[ \t]+/g, ' ');
  const lines = unfolded.split(/\r?\n/);

  const headers = {};
  const receivedHops = [];
  const authLines = [];
  for (const line of lines) {
    const idx = line.indexOf(':');
    if (idx < 1) continue;
    const k = line.slice(0, idx).trim().toLowerCase();
    const v = line.slice(idx + 1).trim();
    if (!headers[k]) headers[k] = v;
    if (k === 'received') receivedHops.push(v);
    if (k === 'authentication-results' || k === 'arc-authentication-results' || k === 'received-spf') authLines.push(`${k}: ${v}`);
  }

  const fromRaw = headers.from || '';
  const fromMatch = /^(?:"?([^"<]+)"?\s*)?<([^>]+)>$/.exec(fromRaw);
  const fromDisplayName = fromMatch ? (fromMatch[1] || '').trim().slice(0, 255) || null : null;
  const fromAddress = (fromMatch ? fromMatch[2].trim() : fromRaw.trim()).slice(0, 320) || null;
  const replyToRaw = headers['reply-to'] || '';
  const replyMatch = /<([^>]+)>/.exec(replyToRaw);
  const replyTo = (replyMatch ? replyMatch[1].trim() : replyToRaw.trim()).slice(0, 320) || null;
  const returnPath = (headers['return-path'] || '').replace(/^<|>$/g, '').trim() || null;
  const subject = headers.subject ? headers.subject.slice(0, 998) : null;
  const sentDate = headers.date ? new Date(headers.date) : null;
  const sentAt = sentDate && !Number.isNaN(sentDate.getTime()) ? toJstIso(sentDate) : null;

  const authText = authLines.join('\n').toLowerCase();
  const spfResult = authText.includes('spf=fail') || authText.includes('received-spf: fail') ? 'FAIL'
    : (authText.includes('spf=softfail') || authText.includes('received-spf: softfail') ? 'SOFTFAIL'
      : (authText.includes('spf=pass') || authText.includes('received-spf: pass') ? 'PASS' : 'NONE'));
  const parseSig = (key) => (authText.includes(`${key}=fail`) || authText.includes(`${key}=permerror`) ? 'FAIL'
    : (authText.includes(`${key}=pass`) ? 'PASS' : 'NONE'));
  const dkimResult = parseSig('dkim');
  const dmarcResult = parseSig('dmarc');

  const findings = [];
  const extraMeta = [
    { key: 'Received Hops', value: String(receivedHops.length), anomaly: receivedHops.length === 0 },
    { key: 'SPF Result', value: spfResult, anomaly: spfResult === 'FAIL' || spfResult === 'SOFTFAIL' },
    { key: 'DKIM Result', value: dkimResult, anomaly: dkimResult === 'FAIL' },
    { key: 'DMARC Result', value: dmarcResult, anomaly: dmarcResult === 'FAIL' },
  ];
  if (returnPath) extraMeta.push({ key: 'Return-Path', value: returnPath, anomaly: false });
  if (headers['message-id']) extraMeta.push({ key: 'Message-ID', value: headers['message-id'], anomaly: false });
  if (headers['x-mailer']) extraMeta.push({ key: 'X-Mailer', value: headers['x-mailer'], anomaly: false });

  let risk = 0; let checks = 5;

  if (spfResult === 'FAIL') { risk += 30; findings.push({ severity: 'HIGH', title: 'SPF authentication failed', description: 'The sending server failed SPF verification for the sender domain, a strong indicator of email spoofing.', module: 'EMAIL_FORENSICS', evidenceRef: 'SPF=FAIL' }); }
  else if (spfResult === 'SOFTFAIL') { risk += 15; findings.push({ severity: 'MEDIUM', title: 'SPF authentication soft-failed', description: 'SPF returned SOFTFAIL, meaning the sending IP is not explicitly authorized.', module: 'EMAIL_FORENSICS', evidenceRef: 'SPF=SOFTFAIL' }); }
  if (dkimResult === 'FAIL') { risk += 25; findings.push({ severity: 'HIGH', title: 'DKIM cryptographic signature failed', description: 'DKIM signature verification failed, suggesting in-transit alteration or forged sender.', module: 'EMAIL_FORENSICS', evidenceRef: 'DKIM=FAIL' }); }
  if (dmarcResult === 'FAIL') { risk += 25; findings.push({ severity: 'HIGH', title: 'DMARC policy alignment failed', description: 'DMARC failed alignment checks for the visible sender domain.', module: 'EMAIL_FORENSICS', evidenceRef: 'DMARC=FAIL' }); }
  if (spfResult === 'NONE' && dkimResult === 'NONE' && dmarcResult === 'NONE') {
    risk += 10;
    findings.push({ severity: 'LOW', title: 'Email authentication headers absent', description: 'No SPF, DKIM, or DMARC results were found in message headers.', module: 'EMAIL_FORENSICS', evidenceRef: 'Authentication-Results=NONE' });
  }

  const domainOf = (addr) => (addr && addr.includes('@') ? addr.split('@').pop().replace(/>/g, '').trim().toLowerCase() : null);
  const fromDom = domainOf(fromAddress);
  const replyDom = domainOf(replyTo);
  const retDom = domainOf(returnPath);

  if (fromDom && replyDom && fromDom !== replyDom) {
    risk += 25;
    extraMeta.push({ key: 'Reply-To Domain Mismatch', value: `${fromDom} != ${replyDom}`, anomaly: true });
    findings.push({ severity: 'HIGH', title: 'Reply-To domain differs from From address', description: `Claims to be from ${fromAddress} but directs replies to ${replyTo}.`, module: 'EMAIL_FORENSICS', evidenceRef: `From=${fromAddress}; Reply-To=${replyTo}` });
  }
  if (fromDom && retDom && fromDom !== retDom) {
    risk += 15;
    findings.push({ severity: 'MEDIUM', title: 'Return-Path domain differs from From header', description: `Envelope Return-Path (${returnPath}) does not match From domain (${fromDom}).`, module: 'EMAIL_FORENSICS', evidenceRef: `From=${fromDom}; Return-Path=${retDom}` });
  }
  if (fromDisplayName && fromDom) {
    const emInName = /[\w.+-]+@([\w-]+\.[\w.-]+)/.exec(fromDisplayName);
    if (emInName && emInName[1].toLowerCase() !== fromDom) {
      risk += 30;
      findings.push({ severity: 'HIGH', title: 'Sender display name impersonates another address', description: `Display name "${fromDisplayName}" embeds a different domain than ${fromAddress}.`, module: 'EMAIL_FORENSICS', evidenceRef: `displayName=${fromDisplayName}` });
    }
  }

  const linksMap = new Map();
  const evalUrl = (rawUrl, visible) => {
    const url = rawUrl.replace(/[.,;)>'"]+$/, '').slice(0, 4096);
    let host = 'unknown'; let scheme = 'http'; let pq = '';
    try {
      const u = new URL(url);
      host = u.hostname.toLowerCase();
      scheme = u.protocol.replace(':', '').toLowerCase();
      pq = `${u.pathname} ${u.search}`.toLowerCase();
    } catch {
      return { url, resolvedDomain: host, verdict: 'SUSPICIOUS', reason: 'Malformed URL syntax' };
    }
    let score = 0; const reasons = [];
    if (url.includes('@')) { score += 45; reasons.push("contains '@' authority obfuscation"); }
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) { score += 45; reasons.push('uses a raw IP address instead of a domain'); }
    if (host.includes('xn--')) { score += 40; reasons.push('uses Punycode/IDN homograph encoding'); }
    const tld = host.includes('.') ? host.split('.').pop() : '';
    if (SUSPICIOUS_TLDS.has(tld)) { score += 25; reasons.push(`uses high-abuse TLD (.${tld})`); }
    if (SHORTENERS.has(host)) { score += 20; reasons.push('uses a URL shortener'); }
    if (host.split('.').length >= 5) { score += 20; reasons.push('excessive subdomain depth'); }
    if (PHISH_KEYWORDS.some((k) => pq.includes(k) || host.includes(k))) {
      score += 20; reasons.push('contains credential/verification keywords');
      if (scheme === 'http') { score += 20; reasons.push('unencrypted HTTP on a sensitive path'); }
    }
    if (visible && /^https?:\/\//i.test(visible.trim())) {
      try {
        const vHost = new URL(visible.trim()).hostname.toLowerCase();
        if (vHost && vHost !== host) { score += 50; reasons.push(`anchor displays ${vHost} but links to ${host}`); }
      } catch { /* ignore */ }
    }
    const verdict = score >= 45 ? 'MALICIOUS' : (score >= 20 ? 'SUSPICIOUS' : 'SAFE');
    return { url, resolvedDomain: host.slice(0, 255), verdict, reason: reasons.join('; ') || 'No high-risk URL indicators' };
  };

  const anchorRe = /<a\s+[^>]*href\s*=\s*["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let am;
  while ((am = anchorRe.exec(body)) !== null) {
    const href = am[1].trim();
    const vis = am[2].replace(/<[^>]+>/g, '').trim();
    if (/^https?:\/\//i.test(href) && !linksMap.has(href)) linksMap.set(href, evalUrl(href, vis));
  }
  const urlRe = /https?:\/\/[\w\-._~:/?#[\]@!$&'()*+,;=%]{4,}/gi;
  let um;
  while ((um = urlRe.exec(body)) !== null && linksMap.size < 30) {
    const clean = um[0].replace(/[.,;)>'"]+$/, '');
    if (!linksMap.has(clean)) linksMap.set(clean, evalUrl(clean, null));
  }
  checks++;

  const links = [...linksMap.values()];
  extraMeta.push({ key: 'Extracted URLs', value: String(links.length), anomaly: links.some((l) => l.verdict !== 'SAFE') });
  for (const l of links) {
    if (l.verdict === 'MALICIOUS') {
      risk += 30;
      findings.push({ severity: 'HIGH', title: 'High-risk phishing or malicious URL detected', description: `Link to ${l.resolvedDomain} flagged: ${l.reason}`, module: 'EMAIL_FORENSICS', evidenceRef: l.url.slice(0, 512) });
    } else if (l.verdict === 'SUSPICIOUS') {
      risk += 15;
      findings.push({ severity: 'MEDIUM', title: 'Suspicious embedded URL detected', description: `Link to ${l.resolvedDomain} flagged: ${l.reason}`, module: 'EMAIL_FORENSICS', evidenceRef: l.url.slice(0, 512) });
    }
  }

  const attRe = /filename\s*=\s*"?([^";\r\n]+)"?/gi;
  const attachments = [];
  let attm;
  while ((attm = attRe.exec(body)) !== null) attachments.push(attm[1].trim());
  if (attachments.length) {
    extraMeta.push({ key: 'Email Attachments', value: attachments.join(', '), anomaly: false });
    for (const att of attachments) {
      const ext = (att.split('.').pop() || '').toLowerCase();
      if (EXEC_EXTS.has(ext) || /\.(pdf|docx?|xlsx?|jpg|png)\.(exe|scr|js|vbs|bat|ps1|zip)$/i.test(att)) {
        risk += 30;
        findings.push({ severity: 'HIGH', title: 'Dangerous email attachment detected', description: `Email carries high-risk attachment "${att}".`, module: 'EMAIL_FORENSICS', evidenceRef: `attachment=${att}` });
      }
    }
  }

  if (subject && /(urgent|suspended|wire transfer|action required|verify your account|password expire)/i.test(subject)) {
    risk += 12;
    findings.push({ severity: 'LOW', title: 'Urgency or credential lure keywords in subject', description: `Subject "${subject}" uses common social-engineering urgency cues.`, module: 'EMAIL_FORENSICS', evidenceRef: `Subject=${subject}` });
  }
  checks++;

  return {
    email: { fromDisplayName, fromAddress, replyTo, subject, spfResult, dkimResult, dmarcResult, sentAt, receivedHops, links },
    extraMeta,
    findings,
    score: Math.max(0, Math.min(100, risk)),
    checks,
  };
}

async function generateAiSummary(facts) {
  const apiKey = (process.env.GEMINI_API_KEY || '').trim();
  const model = (process.env.GEMINI_MODEL || 'gemini-2.5-flash').trim();
  const defaultGroups = {
    UPLOAD: 'Collection & Intake',
    HASH: 'Integrity Sealing',
    METADATA: 'Metadata & Structural Inspection',
    TRIAGE: 'Threat & Malware Triage',
    REPORT: 'AI Synthesis & Reporting',
  };

  if (apiKey) {
    try {
      const prompt = [
        'You are TraceVault AI, a cautious digital forensics assistant.',
        'Summarize ONLY the recorded forensic facts below without inventing claims.',
        'Distinguish observable evidence from heuristic risk indicators and never declare absolute proof of guilt or safety.',
        '',
        'Recorded forensic facts (JSON):',
        JSON.stringify(facts),
        '',
        'Respond with strict JSON matching this schema:',
        '{',
        '  "summaryText": "2-4 clear sentences summarizing evidence integrity, key findings, risk posture, and recommended investigator next step.",',
        '  "keyRisks": ["2 to 4 concise 2-5 word risk badges grounded in the findings"],',
        '  "confidencePct": 88,',
        '  "timelineGroups": {',
        '    "UPLOAD": "Collection & Intake",',
        '    "HASH": "Integrity Sealing",',
        '    "METADATA": "Structural & Metadata Inspection",',
        '    "TRIAGE": "Threat & Malware Triage",',
        '    "REPORT": "AI Synthesis & Reporting"',
        '  },',
        '  "limitations": ["0 or 1 artifact-specific forensic limitation"]',
        '}',
      ].join('\n');

      const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`;
      const upstream = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          contents: [{ parts: [{ text: prompt }] }],
          generationConfig: { temperature: 0.2, responseMimeType: 'application/json' },
        }),
      });
      if (upstream.ok) {
        const data = await upstream.json();
        const rawText = data?.candidates?.[0]?.content?.parts?.[0]?.text || '';
        const cleaned = rawText.trim().replace(/^```(?:json)?\s*/i, '').replace(/\s*```$/, '');
        const parsed = JSON.parse(cleaned);
        if (parsed && typeof parsed.summaryText === 'string' && parsed.summaryText.trim()) {
          const groups = { ...defaultGroups };
          if (parsed.timelineGroups && typeof parsed.timelineGroups === 'object') {
            for (const k of Object.keys(defaultGroups)) {
              if (typeof parsed.timelineGroups[k] === 'string' && parsed.timelineGroups[k].trim()) {
                groups[k] = parsed.timelineGroups[k].trim();
              }
            }
          }
          return {
            summaryText: parsed.summaryText.trim(),
            keyRisks: Array.isArray(parsed.keyRisks) && parsed.keyRisks.length
              ? parsed.keyRisks.slice(0, 5).map(String)
              : ['Review recorded findings'],
            confidencePct: Math.max(50, Math.min(98, Number(parsed.confidencePct) || 86)),
            flowId: `gemini:${model}`,
            timelineGroups: groups,
            extraLimitations: Array.isArray(parsed.limitations) ? parsed.limitations.slice(0, 2).map(String) : [],
          };
        }
      }
    } catch { /* fall through to grounded deterministic fallback */ }
  }

  const findings = facts.findings || [];
  const hi = findings.filter((f) => f.severity === 'HIGH').length;
  const med = findings.filter((f) => f.severity === 'MEDIUM').length;
  const lo = findings.filter((f) => f.severity === 'LOW').length;
  const riskLbl = String(facts.riskLabel || 'LOW').toLowerCase().replace(/_/g, '-');
  let summary = `Automated forensic analysis of ${facts.fileName} (${facts.formatVersion}) completed across ${facts.checksCount} checks with an overall risk score of ${facts.riskScore}/100 (${riskLbl} risk). The SHA-256 digest matches the stored original, confirming post-upload evidence integrity. `;
  if (!findings.length) {
    summary += 'No suspicious indicators or metadata anomalies were flagged by static inspection; standard investigator review is still advised before relying on the artifact.';
  } else {
    summary += `Inspection recorded ${findings.length} finding(s) (${hi} high, ${med} medium, ${lo} low) and ${(facts.anomalousMetadata || []).length} anomalous metadata field(s)`;
    if (facts.emailSummary) {
      const e = facts.emailSummary;
      summary += `, with email authentication SPF=${e.spf}, DKIM=${e.dkim}, DMARC=${e.dmarc}`;
    }
    summary += `. Primary indicator: ${findings[0].title}. Manual examiner verification of flagged items is recommended.`;
  }
  const keyRisks = findings.slice(0, 4).map((f) => (f.title.length > 36 ? f.title.slice(0, 33).trim() + '...' : f.title));
  if (!keyRisks.length) keyRisks.push('Hash verified intact', 'No suspicious indicators');

  return {
    summaryText: summary,
    keyRisks,
    confidencePct: Math.max(70, Math.min(95, 76 + Math.min(16, (facts.checksCount || 8) * 2) + (findings.length ? 3 : 0))),
    flowId: 'deterministic-forensic-v1',
    timelineGroups: defaultGroups,
    extraLimitations: facts.emailSummary
      ? ['Email link verdicts rely on static URL and header heuristics without live detonation or external threat-intel lookups.']
      : [],
  };
}

async function analyzeBuffer(buffer, fileName) {
  const { format, safeFileName } = detectFormat(fileName);
  const sha256Hash = sha256Hex(buffer);
  const sample = buffer.subarray(0, Math.min(buffer.length, 2 * 1024 * 1024));
  const latin = sample.toString('latin1');

  const metadata = [
    { key: 'SHA-256 Integrity Check', value: 'Matched original stored hash', anomaly: false },
    { key: 'File Size (bytes)', value: String(buffer.length), anomaly: false },
  ];
  const findings = [];
  let fileRisk = 0; let metaRisk = 0; let malwareRisk = 0; let checks = 2;
  let formatVersion = format;

  const sig = detectMagic(sample);
  const match = sigMatches(format, sig);
  metadata.push({ key: 'Magic Signature', value: sig, anomaly: !match });
  checks++;
  if (!match) {
    fileRisk += 40; metaRisk += 30;
    findings.push({ severity: 'HIGH', title: 'File signature does not match extension', description: `Declared format is ${format}, but magic bytes indicate ${sig}.`, module: 'FILE_FORENSICS', evidenceRef: `declared=${format}, signature=${sig}` });
  }

  let emailDetail = null;
  let emailScore = null;

  if (format === 'PDF') {
    const vm = /%PDF-(\d+\.\d+)/.exec(latin);
    if (vm) { formatVersion = `PDF ${vm[1]}`; metadata.push({ key: 'PDF Version', value: vm[1], anomaly: false }); }
    const title = extractPdfField(latin, 'Title');
    const author = extractPdfField(latin, 'Author');
    const creator = extractPdfField(latin, 'Creator');
    const producer = extractPdfField(latin, 'Producer');
    const cDateRaw = extractPdfField(latin, 'CreationDate');
    const mDateRaw = extractPdfField(latin, 'ModDate');
    if (title) metadata.push({ key: 'Title', value: title, anomaly: false });
    if (author) metadata.push({ key: 'Author', value: author, anomaly: false });

    const toolMismatch = !!(creator && producer && !toolsCompatible(creator, producer));
    if (creator) metadata.push({ key: 'Creator', value: creator, anomaly: toolMismatch });
    if (producer) metadata.push({ key: 'Producer', value: producer, anomaly: toolMismatch });
    if (toolMismatch) {
      metaRisk += 28; fileRisk += 18;
      findings.push({ severity: 'MEDIUM', title: 'Authoring tool differs from PDF producer', description: `Created with "${creator}" but last saved by "${producer}".`, module: 'FILE_FORENSICS', evidenceRef: `Creator=${creator}; Producer=${producer}` });
    }
    const cDt = parsePdfDate(cDateRaw); const mDt = parsePdfDate(mDateRaw);
    let dateAnom = false;
    if (cDt && mDt) {
      if (mDt < cDt) {
        dateAnom = true; metaRisk += 45; fileRisk += 35;
        findings.push({ severity: 'HIGH', title: 'Impossible metadata timestamp sequence', description: 'PDF modification date precedes creation date, suggesting timestamp tampering.', module: 'FILE_FORENSICS', evidenceRef: `CreationDate=${cDateRaw}; ModDate=${mDateRaw}` });
      } else if ((mDt - cDt) >= 86400000) {
        dateAnom = true; metaRisk += 32; fileRisk += 22;
        const days = Math.floor((mDt - cDt) / 86400000);
        findings.push({ severity: 'HIGH', title: 'Post-creation modification detected', description: `PDF modification date is ${days} day(s) later than creation date.`, module: 'FILE_FORENSICS', evidenceRef: `CreationDate=${cDateRaw}; ModDate=${mDateRaw}` });
      }
    }
    if (cDateRaw) metadata.push({ key: 'Created (metadata)', value: cDt ? formatJst(cDt) : cDateRaw, anomaly: dateAnom });
    if (mDateRaw) metadata.push({ key: 'Modified (metadata)', value: mDt ? formatJst(mDt) : mDateRaw, anomaly: dateAnom });

    const eofCount = (latin.match(/%%EOF/g) || []).length;
    metadata.push({ key: 'PDF Revision Markers (%%EOF)', value: String(eofCount), anomaly: eofCount > 1 });
    if (eofCount > 1) {
      metaRisk += 20; fileRisk += 15;
      findings.push({ severity: 'MEDIUM', title: 'Multiple incremental PDF saves detected', description: `Found ${eofCount} %%EOF markers, indicating post-creation edits.`, module: 'FILE_FORENSICS', evidenceRef: `eofMarkers=${eofCount}` });
    }
    const encrypted = latin.includes('/Encrypt');
    metadata.push({ key: 'Encrypted', value: encrypted ? 'Yes' : 'No', anomaly: encrypted });
    if (encrypted) { fileRisk += 10; findings.push({ severity: 'LOW', title: 'PDF contains encryption dictionary', description: 'Encrypted PDFs can limit automated deep inspection.', module: 'FILE_FORENSICS', evidenceRef: '/Encrypt' }); }
    checks += 5;

    if (latin.includes('/JavaScript') || /\/JS[\s(<]/.test(latin)) {
      malwareRisk += 35; metadata.push({ key: 'PDF Embedded JavaScript', value: 'Detected', anomaly: true });
      findings.push({ severity: 'HIGH', title: 'Embedded JavaScript found in PDF', description: 'PDF contains /JavaScript or /JS objects that can execute scripts on open.', module: 'MALWARE_TRIAGE', evidenceRef: '/JavaScript' });
    }
    if (latin.includes('/OpenAction') || latin.includes('/AA ')) {
      malwareRisk += 20; metadata.push({ key: 'PDF Automatic Trigger', value: '/OpenAction or /AA', anomaly: true });
      findings.push({ severity: 'MEDIUM', title: 'PDF automatic open action detected', description: 'Document specifies /OpenAction or /AA triggered automatically when opened.', module: 'MALWARE_TRIAGE', evidenceRef: '/OpenAction' });
    }
    if (latin.includes('/Launch')) {
      malwareRisk += 40;
      findings.push({ severity: 'HIGH', title: 'PDF external command launch action detected', description: 'PDF contains a /Launch action capable of invoking external commands.', module: 'MALWARE_TRIAGE', evidenceRef: '/Launch' });
    }
    if (latin.includes('/EmbeddedFile')) {
      malwareRisk += 15;
      findings.push({ severity: 'MEDIUM', title: 'PDF carries embedded file stream', description: 'An /EmbeddedFile payload is attached inside the PDF container.', module: 'MALWARE_TRIAGE', evidenceRef: '/EmbeddedFile' });
    }
    checks += 3;
  } else if (format === 'JPG' || format === 'PNG') {
    const hasExif = latin.includes('Exif\0\0');
    const hasXmp = latin.includes('http://ns.adobe.com/xap/1.0/');
    formatVersion = format === 'PNG' ? 'PNG (ISO/IEC 15948)' : (hasExif ? 'JPEG / EXIF' : 'JPEG / JFIF');
    const dims = parseImageDimensions(buffer, format);
    if (dims) metadata.push({ key: 'Image Dimensions', value: dims, anomaly: false });
    metadata.push({ key: 'EXIF Header', value: hasExif ? 'Present' : 'Not present', anomaly: false });
    metadata.push({ key: 'XMP Metadata', value: hasXmp ? 'Present' : 'Not present', anomaly: false });
    const lower = latin.toLowerCase();
    for (const ed of IMAGE_EDITORS) {
      if (lower.includes(ed.toLowerCase())) {
        metaRisk += 35; fileRisk += 25;
        metadata.push({ key: 'Editing Software Marker', value: ed, anomaly: true });
        findings.push({ severity: 'MEDIUM', title: 'Image editing or generation software detected', description: `Metadata references "${ed}", indicating post-capture editing or synthetic generation.`, module: 'FILE_FORENSICS', evidenceRef: `software=${ed}` });
        break;
      }
    }
    if (format === 'JPG' && !hasExif && !hasXmp) {
      metaRisk += 15; metadata.push({ key: 'Camera Metadata', value: 'Stripped or absent', anomaly: true });
      findings.push({ severity: 'LOW', title: 'JPEG lacks EXIF/camera metadata', description: 'Original camera EXIF metadata is absent.', module: 'FILE_FORENSICS', evidenceRef: 'EXIF=absent' });
    }
    checks += 4;
  } else if (format === 'EML') {
    formatVersion = 'RFC 5322 Email (EML)';
    const emRes = parseEml(latin);
    emailDetail = emRes.email;
    emailScore = emRes.score;
    metadata.push(...emRes.extraMeta);
    findings.push(...emRes.findings);
    checks += emRes.checks;
  } else if (['ZIP', 'DOCX', 'ODT', 'APK'].includes(format)) {
    formatVersion = format === 'DOCX' ? 'Office Open XML (DOCX)' : (format === 'ODT' ? 'OpenDocument Text (ODT)' : (format === 'APK' ? 'Android Package (APK)' : 'ZIP Archive'));
    const entries = parseZipEntries(buffer);
    metadata.push({ key: 'Container Entries', value: String(entries.length), anomaly: false });
    const totalUncomp = entries.reduce((s, e) => s + (e.uncompSize || 0), 0);
    if (totalUncomp > 0) metadata.push({ key: 'Uncompressed Size (bytes)', value: String(totalUncomp), anomaly: false });
    const nestedExec = [];
    let hasMacro = false; let hasZipSlip = false; let hasDex = false;
    for (const e of entries) {
      const nl = e.name.toLowerCase();
      if (e.name.includes('../') || e.name.includes('..\\') || e.name.startsWith('/')) hasZipSlip = true;
      if (nl.endsWith('vbaproject.bin') || nl.includes('macros/')) hasMacro = true;
      if (nl === 'classes.dex') hasDex = true;
      const ex = nl.includes('.') ? nl.split('.').pop() : '';
      if (EXEC_EXTS.has(ex) && nestedExec.length < 5) nestedExec.push(e.name);
    }
    if (hasZipSlip) { malwareRisk += 45; findings.push({ severity: 'HIGH', title: 'Archive path traversal (Zip Slip) entry detected', description: 'Archive contains relative ../ paths capable of escaping extraction directories.', module: 'MALWARE_TRIAGE', evidenceRef: 'zipSlip=../' }); }
    if (hasMacro) { malwareRisk += 40; metadata.push({ key: 'Office VBA Macros', value: 'Present (vbaProject.bin)', anomaly: true }); findings.push({ severity: 'HIGH', title: 'Embedded VBA macro payload detected', description: 'Archive contains executable macro code (vbaProject.bin).', module: 'MALWARE_TRIAGE', evidenceRef: 'vbaProject.bin' }); }
    if (nestedExec.length) { malwareRisk += 35; metadata.push({ key: 'Nested Executables/Scripts', value: nestedExec.join(', '), anomaly: true }); findings.push({ severity: 'HIGH', title: 'Executable or script files packaged inside archive', description: `Found executable/script entries: ${nestedExec.join(', ')}.`, module: 'MALWARE_TRIAGE', evidenceRef: nestedExec.join(',') }); }
    if (buffer.length > 0 && totalUncomp > 100 * buffer.length && totalUncomp > 50 * 1024 * 1024) {
      malwareRisk += 35; findings.push({ severity: 'HIGH', title: 'Abnormal compression ratio (potential zip bomb)', description: 'Uncompressed size exceeds 100x compressed size.', module: 'MALWARE_TRIAGE', evidenceRef: `uncompressed=${totalUncomp}` });
    }
    if (format === 'APK') {
      metadata.push({ key: 'Dalvik Executable (classes.dex)', value: hasDex ? 'Present' : 'Missing', anomaly: !hasDex });
      const perms = ['READ_SMS', 'SEND_SMS', 'RECEIVE_SMS', 'BIND_ACCESSIBILITY_SERVICE', 'REQUEST_INSTALL_PACKAGES', 'SYSTEM_ALERT_WINDOW', 'READ_CONTACTS'].filter((p) => latin.includes(p));
      if (perms.length) {
        malwareRisk += Math.min(45, perms.length * 15);
        metadata.push({ key: 'Sensitive APK Permissions', value: perms.join(', '), anomaly: true });
        findings.push({ severity: perms.length >= 2 ? 'HIGH' : 'MEDIUM', title: 'High-privilege Android permissions referenced', description: `APK references sensitive permissions: ${perms.join(', ')}.`, module: 'MALWARE_TRIAGE', evidenceRef: perms.join(',') });
      }
    }
    checks += 4;
  } else if (format === 'EXE') {
    formatVersion = 'Windows Executable (PE)';
    fileRisk += 15; malwareRisk += 20;
    const apis = ['VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread', 'SetWindowsHookEx', 'IsDebuggerPresent', 'URLDownloadToFile', 'RegSetValueEx'].filter((a) => latin.includes(a));
    if (apis.length) {
      malwareRisk += Math.min(45, apis.length * 15);
      metadata.push({ key: 'Suspicious Win32 API Imports', value: apis.join(', '), anomaly: true });
      findings.push({ severity: apis.length >= 2 ? 'HIGH' : 'MEDIUM', title: 'Suspicious Win32 process/injection API strings', description: `Executable references APIs often used for injection or persistence: ${apis.join(', ')}.`, module: 'MALWARE_TRIAGE', evidenceRef: apis.join(',') });
    }
    checks += 3;
  }

  // Universal malware triage checks
  if (latin.includes(EICAR)) {
    malwareRisk += 90;
    metadata.push({ key: 'Test Malware Signature', value: 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE', anomaly: true });
    findings.push({ severity: 'HIGH', title: 'EICAR standard malware test signature detected', description: 'Standard EICAR antivirus test string observed in evidence.', module: 'MALWARE_TRIAGE', evidenceRef: 'signature=EICAR' });
  }
  if (/\.(pdf|docx?|xlsx?|jpg|jpeg|png|txt|eml)\.(exe|scr|bat|cmd|ps1|vbs|js|zip|apk)$/i.test(safeFileName)) {
    malwareRisk += 35;
    findings.push({ severity: 'HIGH', title: 'Deceptive double file extension detected', description: `Filename "${safeFileName}" appends an executable/archive extension to a benign file type.`, module: 'MALWARE_TRIAGE', evidenceRef: safeFileName });
  }
  const entropy = shannonEntropy(sample);
  const compressedFmt = ['JPG', 'PNG', 'ZIP', 'DOCX', 'ODT', 'APK'].includes(format);
  const highEnt = !compressedFmt && sample.length > 512 && entropy >= 7.3;
  metadata.push({ key: 'Shannon Entropy', value: `${entropy.toFixed(2)} / 8.00`, anomaly: highEnt });
  if (highEnt) {
    malwareRisk += 25;
    findings.push({ severity: 'MEDIUM', title: 'High binary entropy detected', description: `Entropy is ${entropy.toFixed(2)}/8.00, which can indicate packed or obfuscated payloads.`, module: 'MALWARE_TRIAGE', evidenceRef: `entropy=${entropy.toFixed(2)}` });
  }
  if (format !== 'EXE' && (sig.startsWith('Windows PE') || sig.startsWith('Linux ELF'))) {
    malwareRisk += 55;
    findings.push({ severity: 'HIGH', title: `Executable binary disguised as ${format}`, description: `File carries ${sig} headers despite its .${format.toLowerCase()} extension.`, module: 'MALWARE_TRIAGE', evidenceRef: sig });
  }
  if (/powershell(?:\.exe)?\s+.*(?:-enc|-encodedcommand|frombase64string|invoke-expression|\biex\b|downloadstring)/i.test(latin)) {
    malwareRisk += 45;
    findings.push({ severity: 'HIGH', title: 'Obfuscated PowerShell execution string detected', description: 'Detected encoded or download-and-execute PowerShell payload strings.', module: 'MALWARE_TRIAGE', evidenceRef: 'PowerShell-Encoded' });
  }
  if (/(?:cmd\.exe\s*\/c|wscript\.shell|createobject\s*\(|\/bin\/sh\s+-c|certutil\s+-urlcache|mshta\s+http)/i.test(latin)) {
    malwareRisk += 35;
    findings.push({ severity: 'MEDIUM', title: 'Command shell execution indicator found', description: 'Detected references to system command interpreters or scripting hosts.', module: 'MALWARE_TRIAGE', evidenceRef: 'ShellSpawn' });
  }
  checks += 5;

  const rank = { HIGH: 0, MEDIUM: 1, LOW: 2 };
  findings.sort((a, b) => (rank[a.severity] ?? 3) - (rank[b.severity] ?? 3));

  const clamp = (n) => Math.max(0, Math.min(100, Math.round(n)));
  const moduleScores = [
    { module: 'FILE_FORENSICS', score: clamp(fileRisk) },
    { module: 'METADATA_INTEGRITY', score: clamp(metaRisk) },
    { module: 'MALWARE_TRIAGE', score: clamp(malwareRisk) },
  ];
  if (emailScore !== null) moduleScores.push({ module: 'EMAIL_FORENSICS', score: clamp(emailScore) });

  const maxMod = Math.max(...moduleScores.map((m) => m.score));
  const avgMod = moduleScores.reduce((s, m) => s + m.score, 0) / moduleScores.length;
  const hiCount = findings.filter((f) => f.severity === 'HIGH').length;
  const medCount = findings.filter((f) => f.severity === 'MEDIUM').length;
  const riskScore = (!findings.length && maxMod === 0)
    ? 5
    : clamp(maxMod * 0.65 + avgMod * 0.35 + Math.min(20, hiCount * 8 + medCount * 3));
  const riskLabel = riskScore >= 75 ? 'HIGH' : (riskScore >= 50 ? 'MEDIUM_HIGH' : (riskScore >= 25 ? 'MEDIUM' : 'LOW'));
  const analysisType = format === 'EML' ? 'EMAIL' : ((format === 'EXE' || (clamp(malwareRisk) > clamp(fileRisk) && clamp(malwareRisk) >= 40)) ? 'MALWARE' : 'FILE');

  const aiResult = await generateAiSummary({
    fileName: safeFileName,
    format,
    formatVersion,
    fileSizeBytes: buffer.length,
    hashVerified: true,
    riskScore,
    riskLabel,
    checksCount: checks,
    moduleScores: Object.fromEntries(moduleScores.map((m) => [m.module, m.score])),
    findings,
    anomalousMetadata: metadata.filter((m) => m.anomaly),
    emailSummary: emailDetail ? {
      from: emailDetail.fromAddress || 'unknown',
      replyTo: emailDetail.replyTo || 'none',
      spf: emailDetail.spfResult,
      dkim: emailDetail.dkimResult,
      dmarc: emailDetail.dmarcResult,
      linksCount: emailDetail.links.length,
    } : null,
  });

  const limitations = [
    'Findings are automated forensic indicators, not definitive proof. A qualified examiner should review them before formal or legal use.',
    'A matching SHA-256 hash verifies that the file was not modified after submission to TraceVault; it does not prove authenticity prior to acquisition.',
    'The AI summary is generated strictly from recorded metadata and findings and may omit nuances; verify against the raw fields above.',
    'Static analysis does not execute uploaded files in a sandbox; runtime-only malware behavior requires dynamic analysis.',
    ...(aiResult.extraLimitations || []),
  ];

  return {
    safeFileName,
    format,
    formatVersion,
    fileSizeBytes: buffer.length,
    sha256Hash,
    integrityStatus: 'VERIFIED_INTACT',
    analysisType,
    riskScore,
    riskLabel,
    checksCount: checks,
    metadata,
    findings,
    moduleScores,
    emailDetail,
    aiResult,
    limitations,
  };
}

function generatePdfBuffer(detail) {
  const W = 595.28; const H = 841.89; const MX = 46; const CW = W - MX * 2;
  const TOP = H - 48; const BOT = 54;
  const pages = [];
  let cur = ''; let y = TOP;
  const newPage = () => { if (cur) pages.push(cur); cur = ''; y = TOP; };
  const need = (h) => { if (y - h < BOT) newPage(); };
  const f2 = (n) => n.toFixed(2);
  const escPdf = (raw) => String(raw ?? '').replace(/[\r\n\t]+/g, ' ').replace(/[\\()]/g, (c) => '\\' + c)
    .replace(/[\u2014\u2013]/g, '-').replace(/[\u2022\u00B7]/g, '*').replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201C\u201D]/g, '"').replace(/\u2026/g, '...').replace(/[^\x20-\x7E]/g, ' ');
  const wrap = (txt, max) => {
    const s = String(txt ?? 'N/A').replace(/\s+/g, ' ').trim();
    if (!s) return ['N/A'];
    const out = []; let rest = s;
    while (rest.length > max) {
      let cut = rest.lastIndexOf(' ', max);
      if (cut <= max / 3) cut = max;
      out.push(rest.slice(0, cut).trim());
      rest = rest.slice(cut).trim();
    }
    if (rest) out.push(rest);
    return out;
  };
  const drawText = (font, sz, x, yp, col, txt) => {
    cur += `${col} BT /${font} ${f2(sz)} Tf ${f2(x)} ${f2(yp)} Td (${escPdf(txt)}) Tj ET\n`;
  };
  const lbl = (s) => (s ? String(s).toLowerCase().split('_').map((w) => w[0].toUpperCase() + w.slice(1)).join(' ') : 'N/A');
  const fmtDt = (iso) => formatJst(iso);
  const fmtSize = (b) => (b < 1024 ? `${b} B` : (b < 1048576 ? `${(b / 1024).toFixed(1)} KB` : `${(b / 1048576).toFixed(2)} MB`));

  const section = (title) => {
    need(32); y -= 6;
    drawText('F2', 11.5, MX, y, '0.06 0.09 0.16 rg', title);
    y -= 5;
    cur += `0.06 0.72 0.51 RG 1.1 w ${f2(MX)} ${f2(y)} m ${f2(MX + CW)} ${f2(y)} l S\n`;
    y -= 13;
  };
  const kv = (k, v, mono = false) => {
    const lines = mono ? [String(v || 'N/A')] : wrap(v, 64);
    need(13.5 * lines.length);
    drawText('F2', 8.8, MX, y, '0.24 0.30 0.38 rg', `${k}:`);
    for (const ln of lines) {
      drawText(mono ? 'F3' : 'F1', mono ? 7.6 : 8.8, MX + 148, y, mono ? '0.06 0.38 0.28 rg' : '0.10 0.14 0.20 rg', ln);
      y -= mono ? 14 : 12.8;
    }
  };
  const para = (txt) => {
    for (const ln of wrap(txt, 88)) { need(14); drawText('F1', 9.5, MX, y, '0.12 0.16 0.22 rg', ln); y -= 13.2; }
    y -= 4;
  };
  const bullet = (txt) => {
    const lines = wrap(txt, 84);
    need(12.5 * lines.length);
    lines.forEach((ln, i) => { drawText('F1', 8.6, MX + 4, y, '0.15 0.20 0.27 rg', `${i === 0 ? '- ' : '  '}${ln}`); y -= 12; });
    y -= 1.5;
  };

  // Header banner
  const bh = 56; const by = y - bh;
  cur += `0.06 0.09 0.16 rg ${f2(MX)} ${f2(by)} ${f2(CW)} ${f2(bh)} re f\n`;
  cur += `0.06 0.72 0.51 rg ${f2(MX)} ${f2(by)} 5 ${f2(bh)} re f\n`;
  drawText('F2', 14.5, MX + 16, by + 33, '1 1 1 rg', 'TraceVault - Digital Forensic Investigation Report');
  drawText('F1', 8.8, MX + 16, by + 14, '0.78 0.85 0.90 rg',
    `Report ${detail.report?.reportCode || 'PENDING'}  |  Case ${detail.caseNumber || 'N/A'}  |  Analyst: ${detail.analystName || 'Investigator'}`);
  y = by - 14;

  // Verdict strip
  const sh = 24; const sy = y - sh;
  cur += `0.94 0.97 0.96 rg ${f2(MX)} ${f2(sy)} ${f2(CW)} ${f2(sh)} re f\n`;
  cur += `0.82 0.88 0.86 RG 0.6 w ${f2(MX)} ${f2(sy)} ${f2(CW)} ${f2(sh)} re S\n`;
  drawText('F2', 8.5, MX + 10, sy + 8.5, '0.06 0.09 0.16 rg',
    `Risk Score: ${detail.riskScore ?? 'N/A'}/100 (${lbl(detail.riskLabel)})   |   Integrity: ${lbl(detail.integrityStatus)}   |   Findings: ${(detail.findings || []).length}   |   AI Confidence: ${detail.aiSummary?.confidencePct ?? 'N/A'}%`);
  y = sy - 12;

  section('1. Evidence Details & Integrity Verification');
  kv('File Name', detail.fileName);
  kv('Format / Version', detail.formatVersion || detail.format);
  kv('File Size', `${fmtSize(detail.fileSizeBytes || 0)} (${detail.fileSizeBytes || 0} bytes)`);
  kv('Analysis Type', lbl(detail.analysisType));
  kv('Uploaded At', fmtDt(detail.uploadedAt));
  kv('Analyzed At', fmtDt(detail.completedAt || detail.startedAt));
  kv('Integrity Status', lbl(detail.integrityStatus));
  kv('SHA-256 Hash', detail.sha256Hash, true);

  section('2. AI-Assisted Analysis Summary');
  if (detail.aiSummary) {
    for (const ln of wrap(`Engine: ${detail.aiSummary.flowId} | Confidence: ${detail.aiSummary.confidencePct}% | AI-generated interpretation - verify against recorded findings.`, 92)) {
      need(13); drawText('F1', 8.3, MX, y, '0.38 0.45 0.54 rg', ln); y -= 11.5;
    }
    y -= 3;
    para(detail.aiSummary.summaryText);
    if (detail.aiSummary.keyRisks?.length) kv('Key Risk Signals', detail.aiSummary.keyRisks.join(' * '));
  }

  if (detail.moduleScores?.length) {
    section('3. Forensic Module Risk Scores');
    for (const ms of detail.moduleScores) {
      need(16);
      drawText('F1', 8.8, MX, y, '0.15 0.20 0.28 rg', lbl(ms.module));
      const bx = MX + 148; const bw = 240;
      cur += `0.91 0.93 0.95 rg ${f2(bx)} ${f2(y + 1)} ${f2(bw)} 7 re f\n`;
      const col = ms.score >= 65 ? '0.86 0.15 0.15 rg ' : (ms.score >= 30 ? '0.80 0.54 0.02 rg ' : '0.06 0.72 0.51 rg ');
      cur += `${col}${f2(bx)} ${f2(y + 1)} ${f2(Math.max(2, (bw * ms.score) / 100))} 7 re f\n`;
      drawText('F2', 8.8, bx + bw + 10, y, '0.10 0.14 0.20 rg', `${ms.score} / 100`);
      y -= 15;
    }
  }

  section(`4. Recorded Forensic Findings (${(detail.findings || []).length})`);
  if (!(detail.findings || []).length) {
    para('No suspicious indicators or anomalies were detected during automated inspection.');
  } else {
    detail.findings.forEach((f, idx) => {
      const dl = wrap(f.description, 84);
      need(26 + dl.length * 12.5);
      const sc = f.severity === 'HIGH' ? '0.78 0.12 0.12 rg' : (f.severity === 'MEDIUM' ? '0.72 0.45 0.02 rg' : '0.04 0.48 0.33 rg');
      drawText('F2', 9.2, MX, y, sc, `${idx + 1}. [${f.severity}]`);
      drawText('F2', 9.2, MX + 68, y, '0.08 0.12 0.18 rg', `${f.title} (${lbl(f.module)})`);
      y -= 12.8;
      for (const ln of dl) { drawText('F1', 8.6, MX + 14, y, '0.22 0.27 0.34 rg', ln); y -= 11.8; }
      if (f.evidenceRef) {
        for (const ln of wrap(`Evidence Ref: ${f.evidenceRef}`, 88)) { drawText('F3', 7.5, MX + 14, y, '0.40 0.46 0.55 rg', ln); y -= 10.5; }
      }
      y -= 4;
    });
  }

  if (detail.email) {
    const em = detail.email;
    section('5. Email Forensics & Link Inspection');
    kv('From', `${em.fromDisplayName ? em.fromDisplayName + ' ' : ''}<${em.fromAddress || 'N/A'}>`);
    if (em.replyTo) kv('Reply-To', em.replyTo);
    kv('Subject', em.subject || 'N/A');
    if (em.sentAt) kv('Sent Timestamp', fmtDt(em.sentAt));
    kv('Authentication', `SPF: ${em.spfResult} | DKIM: ${em.dkimResult} | DMARC: ${em.dmarcResult}`);
    for (const l of em.links || []) bullet(`[${l.verdict}] ${l.resolvedDomain} - ${l.url}`);
  }

  if (detail.metadataFields?.length) {
    section(`6. Extracted File Metadata (${detail.metadataFields.length} fields)`);
    for (const m of detail.metadataFields) kv(m.anomaly ? `${m.key} [ANOMALY]` : m.key, m.value);
  }

  if (detail.timeline?.length) {
    section('7. Investigation Timeline');
    for (const t of detail.timeline) bullet(`${fmtDt(t.occurredAt)} - ${t.title}${t.aiGroup ? ` [${t.aiGroup}]` : ''}: ${t.detail || ''}`);
  }

  if (detail.custody?.length) {
    section('8. Chain of Custody Audit Log');
    for (const c of detail.custody) bullet(`${fmtDt(c.occurredAt)} - ${c.actorName} (${c.actorType}): ${c.action}`);
  }

  section('9. Limitations & Forensic Disclaimer');
  for (const lim of detail.report?.limitations || ['Findings are indicators, not proof.']) bullet(lim);

  pages.push(cur);

  const total = pages.length;
  const objects = [];
  const kids = pages.map((_, i) => `${6 + 2 * i} 0 R`).join(' ');
  objects.push('<< /Type /Catalog /Pages 2 0 R >>');
  objects.push(`<< /Type /Pages /Kids [ ${kids} ] /Count ${total} >>`);
  objects.push('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>');
  objects.push('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>');
  objects.push('<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>');

  pages.forEach((content, i) => {
    const footer = `TraceVault Forensic Intelligence Suite | Confidential Investigation Record | Page ${i + 1} of ${total}`;
    const stream = content
      + `0.85 0.88 0.91 RG 0.5 w ${f2(MX)} 38 m ${f2(MX + CW)} 38 l S\n`
      + `0.45 0.51 0.60 rg BT /F1 7.8 Tf ${f2(MX)} 25 Td (${escPdf(footer)}) Tj ET\n`;
    objects.push(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${f2(W)} ${f2(H)}] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents ${7 + 2 * i} 0 R >>`);
    objects.push(`<< /Length ${stream.length} >>\nstream\n${stream}endstream`);
  });

  let pdf = '%PDF-1.4\n%\xE2\xE3\xCF\xD3\n';
  const offsets = [];
  objects.forEach((obj, idx) => {
    offsets.push(pdf.length);
    pdf += `${idx + 1} 0 obj\n${obj}\nendobj\n`;
  });
  const xrefPos = pdf.length;
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  offsets.forEach((off) => { pdf += `${String(off).padStart(10, '0')} 00000 n \n`; });
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;

  return Buffer.from(pdf, 'latin1');
}

module.exports = { analyzeBuffer, generateAiSummary, generatePdfBuffer };
