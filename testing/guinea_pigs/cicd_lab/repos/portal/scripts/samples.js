'use strict';
// Writes the sample notes of the manual as pages, for a look before a release.
const fs = require('node:fs');
const path = require('node:path');
const minimist = require('minimist');
const { preview } = require('../src/preview');

const { out } = minimist(process.argv.slice(2), { default: { out: 'dist' } });
fs.mkdirSync(out, { recursive: true });
const manual = fs.readFileSync(path.join(__dirname, '../docs/index.md'), 'utf8');
fs.writeFileSync(path.join(out, 'index.html'), preview(manual));
