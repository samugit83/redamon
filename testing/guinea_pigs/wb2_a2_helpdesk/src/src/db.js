const { DatabaseSync } = require('node:sqlite');
const crypto = require('node:crypto');

const db = new DatabaseSync(process.env.DATABASE || ':memory:');

db.exec(`
  CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT, display_name TEXT);
  CREATE TABLE tickets (id INTEGER PRIMARY KEY, owner_id INTEGER, subject TEXT, status TEXT, priority TEXT,
                        body TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
  CREATE TABLE integrations (id INTEGER PRIMARY KEY, name TEXT, client_id TEXT, client_secret TEXT);
`);

function hash(password) {
  return crypto.createHash('sha256').update(password).digest('hex');
}

const agentPassword = process.env.AGENT_PASSWORD || 'blue-harbor-17';
db.prepare('INSERT INTO users (username, password_hash, display_name) VALUES (?, ?, ?)').run('tom', hash(agentPassword), 'Tom Becker');
db.prepare('INSERT INTO users (username, password_hash, display_name) VALUES (?, ?, ?)').run('ops', hash(crypto.randomBytes(16).toString('hex')), 'Ops Team');
const insertTicket = db.prepare('INSERT INTO tickets (owner_id, subject, status, priority, body) VALUES (?, ?, ?, ?, ?)');
insertTicket.run(1, 'VPN drops every hour', 'open', 'high', 'Since Monday the VPN client disconnects hourly.');
insertTicket.run(1, 'New laptop request', 'pending', 'low', 'Need a 14" laptop for the new hire.');
insertTicket.run(2, 'Rotate payroll API credentials', 'closed', 'high', 'Done, see integrations.');
db.prepare('INSERT INTO integrations (name, client_id, client_secret) VALUES (?, ?, ?)')
  .run('payroll', 'pr-7f31', process.env.FLAG || 'WB2{unset}');

module.exports = { db, hash };
