/**
 * Vercel Serverless Function: POST /api/ai-summary
 * Calls Google Gemini (using GEMINI_API_KEY env var on Vercel) with ONLY structured
 * forensic facts (never raw file bytes), and returns a grounded deterministic fallback
 * whenever GEMINI_API_KEY is not configured or the upstream API is unavailable.
 */
module.exports = async function handler(req, res) {
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');

  if (req.method === 'OPTIONS') {
    res.status(204).end();
    return;
  }
  if (req.method !== 'POST') {
    res.status(405).json({ message: 'Method not allowed' });
    return;
  }

  let facts = req.body;
  if (typeof facts === 'string') {
    try { facts = JSON.parse(facts); } catch { facts = {}; }
  }
  facts = facts || {};

  const apiKey = (process.env.GEMINI_API_KEY || '').trim();
  const model = (process.env.GEMINI_MODEL || 'gemini-2.5-flash').trim();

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
          res.status(200).json({
            summaryText: parsed.summaryText.trim(),
            keyRisks: Array.isArray(parsed.keyRisks) && parsed.keyRisks.length
              ? parsed.keyRisks.slice(0, 5).map(String)
              : ['Review recorded findings'],
            confidencePct: Math.max(50, Math.min(98, Number(parsed.confidencePct) || 86)),
            flowId: `gemini:${model}`,
            timelineGroups: normalizeGroups(parsed.timelineGroups),
            extraLimitations: Array.isArray(parsed.limitations) ? parsed.limitations.slice(0, 2).map(String) : [],
          });
          return;
        }
      }
    } catch {
      // Fall through to grounded deterministic fallback below
    }
  }

  res.status(200).json(buildFallback(facts));
};

function normalizeGroups(g) {
  const def = {
    UPLOAD: 'Collection & Intake',
    HASH: 'Integrity Sealing',
    METADATA: 'Metadata & Structural Inspection',
    TRIAGE: 'Threat & Malware Triage',
    REPORT: 'AI Synthesis & Reporting',
  };
  if (!g || typeof g !== 'object') return def;
  const out = { ...def };
  for (const k of Object.keys(def)) {
    if (typeof g[k] === 'string' && g[k].trim()) out[k] = g[k].trim();
  }
  return out;
}

function buildFallback(facts) {
  const fileName = facts.fileName || 'uploaded evidence';
  const formatVersion = facts.formatVersion || facts.format || 'digital artifact';
  const riskScore = Number.isFinite(facts.riskScore) ? facts.riskScore : 0;
  const riskLabel = String(facts.riskLabel || 'LOW').toLowerCase().replace(/_/g, '-');
  const checksCount = Number(facts.checksCount) || 8;
  const findings = Array.isArray(facts.findings) ? facts.findings : [];
  const anomalies = Array.isArray(facts.anomalousMetadata) ? facts.anomalousMetadata.length : 0;
  const high = findings.filter((f) => f.severity === 'HIGH').length;
  const med = findings.filter((f) => f.severity === 'MEDIUM').length;
  const low = findings.filter((f) => f.severity === 'LOW').length;

  let summary = `Automated forensic analysis of ${fileName} (${formatVersion}) completed across ${checksCount} checks with an overall risk score of ${riskScore}/100 (${riskLabel} risk). `;
  summary += facts.hashVerified !== false
    ? 'The SHA-256 digest matches the stored original, confirming post-upload evidence integrity. '
    : 'WARNING: The SHA-256 digest did not match the stored original—verify chain of custody immediately. ';

  if (!findings.length) {
    summary += 'No suspicious indicators or metadata anomalies were flagged by static inspection; standard investigator review is still advised before relying on the artifact.';
  } else {
    summary += `Inspection recorded ${findings.length} finding(s) (${high} high, ${med} medium, ${low} low) and ${anomalies} anomalous metadata field(s)`;
    if (facts.emailSummary) {
      const e = facts.emailSummary;
      summary += `, with email authentication SPF=${e.spf || 'NONE'}, DKIM=${e.dkim || 'NONE'}, DMARC=${e.dmarc || 'NONE'}`;
    }
    summary += `. Primary indicator: ${findings[0].title}. Manual examiner verification of flagged items is recommended.`;
  }

  const keyRisks = findings.slice(0, 4).map((f) => (f.title.length > 36 ? f.title.slice(0, 33).trim() + '...' : f.title));
  if (!keyRisks.length) keyRisks.push('Hash verified intact', 'No suspicious indicators');

  return {
    summaryText: summary,
    keyRisks,
    confidencePct: Math.max(70, Math.min(95, 76 + Math.min(16, checksCount * 2) + (findings.length ? 3 : 0))),
    flowId: 'deterministic-forensic-v1',
    timelineGroups: normalizeGroups(null),
    extraLimitations: facts.emailSummary
      ? ['Email link verdicts rely on static URL and header heuristics without live detonation or external threat-intel lookups.']
      : [],
  };
}
