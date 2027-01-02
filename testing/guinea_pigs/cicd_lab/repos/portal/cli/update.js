'use strict';
const { execFile } = require('node:child_process');
const { verify } = require('node:crypto');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');

const FEED = 'https://cli.acme.invalid/latest.json';
// The private half signs a release on a computer without a network.
const PUBLIC_KEY = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA1N9UtiDWIA8BfUrd11Aj5Ng5lBpLe6ynGzNi+MHxPSY=
-----END PUBLIC KEY-----`;

const isOurs = (program, signature, key = PUBLIC_KEY) => verify(null, program, key, Buffer.from(signature, 'base64'));

/** Installs the newest version when it is not the one that runs. */
async function update(current) {
  const feed = await (await fetch(FEED)).json();
  if (feed.version === current) return false;
  const program = Buffer.from(await (await fetch(feed.url)).arrayBuffer());
  if (!isOurs(program, feed.signature)) throw new Error('the update is not signed by ACME');
  const file = path.join(os.tmpdir(), path.basename(feed.url));
  await fs.writeFile(file, program, { mode: 0o755 });
  execFile(file, ['--install']);
  return true;
}

module.exports = { isOurs, update };
