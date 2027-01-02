'use strict';
const { execFile } = require('node:child_process');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');

const FEED = 'http://l06-registry.invalid:9000/acme-downloads/desktop/latest.json';

/** Installs the newest version when it is not the one that runs. */
async function update(current) {
  const feed = await (await fetch(FEED)).json();
  if (feed.version === current) return false;
  const program = Buffer.from(await (await fetch(feed.url)).arrayBuffer());
  const file = path.join(os.tmpdir(), path.basename(feed.url));
  await fs.writeFile(file, program, { mode: 0o755 });
  execFile(file, ['--install']);
  return true;
}

module.exports = { update };
