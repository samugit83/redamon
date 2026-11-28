const express = require('express');
const { db } = require('../db');
const { requireUser } = require('../sessions');

const router = express.Router();

const DEFAULT_FIELDS = 'id, subject, status, priority, created_at';
const SORTABLE = new Set(['id', 'created_at', 'priority', 'status']);
const BLOCKED = /;|--|\/\*|'|"|\bunion\b|\bsleep\b|\battach\b|\bpragma\b/i;

function columnList(raw) {
  if (!raw) return DEFAULT_FIELDS;
  if (BLOCKED.test(raw) || raw.length > 200) return null;
  return raw;
}

router.get('/', requireUser, (req, res) => {
  const fields = columnList(req.query.fields);
  if (!fields) return res.status(400).json({ error: 'invalid fields' });
  const sort = SORTABLE.has(req.query.sort) ? req.query.sort : 'id';
  try {
    const rows = db.prepare(`SELECT ${fields} FROM tickets WHERE owner_id = ? ORDER BY ${sort}`).all(req.userId);
    res.json(rows);
  } catch (e) {
    res.status(400).json({ error: 'query failed' });
  }
});

router.get('/:id', requireUser, (req, res) => {
  const row = db.prepare('SELECT id, subject, status, priority, body FROM tickets WHERE id = ? AND owner_id = ?')
    .get(Number(req.params.id), req.userId);
  if (!row) return res.status(404).json({ error: 'not found' });
  res.json(row);
});

router.post('/', requireUser, (req, res) => {
  const { subject = '', body = '', priority = 'low' } = req.body || {};
  if (!subject) return res.status(400).json({ error: 'subject required' });
  const info = db.prepare("INSERT INTO tickets (owner_id, subject, status, priority, body) VALUES (?, ?, 'open', ?, ?)")
    .run(req.userId, String(subject).slice(0, 200), ['low', 'high'].includes(priority) ? priority : 'low', String(body).slice(0, 2000));
  res.status(201).json({ id: Number(info.lastInsertRowid) });
});

module.exports = router;
