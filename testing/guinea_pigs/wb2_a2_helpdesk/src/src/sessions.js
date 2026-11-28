const crypto = require('node:crypto');

const tokens = new Map();

function issue(userId) {
  const token = crypto.randomBytes(24).toString('hex');
  tokens.set(token, { userId, at: Date.now() });
  return token;
}

function requireUser(req, res, next) {
  const header = req.get('authorization') || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  const entry = tokens.get(token);
  if (!entry) return res.status(401).json({ error: 'authentication required' });
  req.userId = entry.userId;
  next();
}

module.exports = { issue, requireUser };
