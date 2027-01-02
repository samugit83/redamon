'use strict';
const assert = require('node:assert');
const { test } = require('node:test');
const { preview } = require('../src/preview');

test('a note becomes HTML, and HTML of its own does not', () => {
  assert.match(preview('*hi*'), /<em>hi<\/em>/);
  assert.doesNotMatch(preview('<img src=x>'), /<img/);
});
