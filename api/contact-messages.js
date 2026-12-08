/**
 * Vercel Serverless Function: POST /api/contact-messages
 * Validates and accepts public contact form inquiries when deployed on Vercel.
 */
module.exports = async function handler(req, res) {
  res.setHeader('Content-Type', 'application/json');
  if (req.method === 'OPTIONS') { res.status(204).end(); return; }
  if (req.method !== 'POST') { res.status(405).json({ message: 'Method not allowed' }); return; }

  let body = req.body;
  if (typeof body === 'string') {
    try { body = JSON.parse(body); } catch { body = {}; }
  }
  const { fullName, email, topic, message, consent } = body || {};
  if (!fullName || !email || !message || !consent) {
    res.status(400).json({ message: 'Please complete all required fields and accept the privacy notice.' });
    return;
  }
  res.status(201).json({
    id: `msg_${Date.now()}`,
    status: 'OPEN',
    topic: topic || 'OTHER',
    message: 'Your inquiry has been received by the TraceVault team.',
  });
};
