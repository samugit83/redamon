const express = require('express');
const { db, hash } = require('../db');
const { issue } = require('../sessions');

const router = express.Router();

router.post('/login', (req, res) => {
  const { username = '', password = '' } = req.body || {};
  const user = db.prepare('SELECT id, password_hash, display_name FROM users WHERE username = ?').get(username);
  if (!user || user.password_hash !== hash(password)) return res.status(401).json({ error: 'invalid credentials' });
  res.json({ token: issue(user.id), name: user.display_name });
});

module.exports = router;
