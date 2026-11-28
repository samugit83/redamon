const path = require('node:path');
const express = require('express');

const app = express();
app.use(express.json({ limit: '32kb' }));
app.use(express.static(path.join(__dirname, '..', 'public')));
app.use('/api', require('./routes/auth'));
app.use('/api/tickets', require('./routes/tickets'));
app.get('/healthz', (req, res) => res.send('ok'));

app.listen(3000, '0.0.0.0', () => console.log('helpdesk listening on 3000'));
