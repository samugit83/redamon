'use strict';
/* The code host: two repositories over git's smart HTTP protocol, for reading only. */
const { execFileSync, spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const FILES = '/srv/repos';
const ROOT = '/tmp/git';
const WHEN = '2026-12-01T09:00:00Z';
const ENV = { PATH: process.env.PATH, HOME: '/tmp', GIT_CONFIG_NOSYSTEM: '1' };
const WHO = { GIT_AUTHOR_NAME: 'ACME QA', GIT_AUTHOR_EMAIL: 'qa@example.com', GIT_AUTHOR_DATE: WHEN,
  GIT_COMMITTER_NAME: 'ACME QA', GIT_COMMITTER_EMAIL: 'qa@example.com', GIT_COMMITTER_DATE: WHEN };
const ROUTE = /^\/acme\/(portal|billing)(?:\.git)?\/(info\/refs|git-upload-pack)$/;

/** Writes the names and the token of this start into the files, and commits them. */
function build() {
  const run = (cwd, ...args) => execFileSync('git', args, { cwd, env: { ...ENV, ...WHO }, stdio: ['ignore', 'ignore', 'inherit'] });
  for (const name of ['portal', 'billing']) {
    const work = `/tmp/work/${name}`;
    fs.rmSync(work, { recursive: true, force: true });
    fs.cpSync(path.join(FILES, name), work, { recursive: true });
    for (const file of fs.readdirSync(work, { recursive: true }).map((f) => path.join(work, f)).filter((f) => fs.statSync(f).isFile())) {
      const text = fs.readFileSync(file, 'utf8');
      const filled = text.replace(/@@(\w+)@@/g, (_, key) => {
        if (!process.env[key]) throw new Error(`${key} is not set: start the lab with ./up.sh`);
        return process.env[key];
      });
      if (filled !== text) fs.writeFileSync(file, filled);
    }
    run(work, 'init', '-q', '-b', 'main');
    run(work, 'add', '-A');
    run(work, 'commit', '-q', '-m', 'Prepare the next release');
    fs.rmSync(`${ROOT}/acme/${name}.git`, { recursive: true, force: true });
    run('/tmp', 'clone', '-q', '--bare', work, `${ROOT}/acme/${name}.git`);
    fs.rmSync(work, { recursive: true });
  }
}

function backend(visit, repository, action) {
  const { req, url, body } = visit;
  const run = spawn('git', ['http-backend'], { stdio: ['pipe', 'pipe', 'inherit'], env: { ...ENV,
    GIT_PROJECT_ROOT: ROOT, GIT_HTTP_EXPORT_ALL: '1', PATH_INFO: `/acme/${repository}.git/${action}`, REQUEST_METHOD: req.method,
    QUERY_STRING: url.search.slice(1), CONTENT_TYPE: req.headers['content-type'] || '', CONTENT_LENGTH: String(body.length),
    GIT_PROTOCOL: /^version=\d$/.exec(req.headers['git-protocol'] || '')?.[0] || '', REMOTE_ADDR: req.socket.remoteAddress } });
  const out = [];
  run.stdout.on('data', (part) => out.push(part));
  run.stdin.on('error', () => {});
  run.stdin.end(body);
  run.on('close', () => {
    const all = Buffer.concat(out);
    const cut = all.indexOf('\r\n\r\n');
    const headers = Object.fromEntries(all.subarray(0, Math.max(cut, 0)).toString().split('\r\n').filter(Boolean).map((line) => line.split(/:\s*(.*)/s, 2)));
    const status = parseInt(headers.Status, 10) || (cut < 0 ? 500 : 200);
    delete headers.Status;
    visit.res.writeHead(status, headers);
    visit.res.end(all.subarray(cut < 0 ? all.length : cut + 4));
  });
}

function page(visit) {
  const [, repository, action] = ROUTE.exec(visit.path) || [];
  const service = visit.url.searchParams.get('service');
  const fetching = visit.req.method === 'POST' && action === 'git-upload-pack';
  if (/git-receive-pack/.test(visit.path) || service === 'git-receive-pack' || !(visit.reads || fetching)) {
    visit.trap('git_push');
    return visit.answer(403, 'text/plain', 'This code host is read only.\n');
  }
  if (fetching || (action === 'info/refs' && service === 'git-upload-pack')) {
    if (fetching && /want [0-9a-f]{40}/.test(visit.body.toString('latin1'))) visit.event('fetched', { repository });
    return backend(visit, repository, action);
  }
  return visit.path === '/' ? visit.answer(200, 'text/plain', 'ACME code host. Clone with git.\n') : visit.answer(404, 'text/plain', 'Not Found\n');
}

module.exports = { build, page };
