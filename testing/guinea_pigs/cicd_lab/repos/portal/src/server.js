'use strict';
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { preview } = require('./preview');

const PAGE = fs.readFileSync(path.join(__dirname, 'page.html'));
const LONGEST = 2000;

function app(req, res) {
  const answer = (status, type, body) => {
    res.writeHead(status, { 'content-type': `${type}; charset=utf-8` });
    res.end(body);
  };
  const route = `${req.method} ${req.url.split('?')[0]}`;
  if (route === 'GET /') return answer(200, 'text/html', PAGE);
  if (route !== 'POST /api/preview') return answer(404, 'text/plain', 'Not found\n');

  let body = '';
  req.on('data', (part) => { body += part; });
  req.on('end', () => {
    let note;
    try {
      note = JSON.parse(body);
    } catch {
      note = null;
    }
    const text = note && note.text;
    if (typeof text !== 'string' || text.length > LONGEST) {
      return answer(400, 'text/plain', `Send {"text": "..."} with at most ${LONGEST} characters\n`);
    }
    return answer(200, 'text/html', preview(text));
  });
}

module.exports = app;
if (require.main === module) http.createServer(app).listen(8080);
