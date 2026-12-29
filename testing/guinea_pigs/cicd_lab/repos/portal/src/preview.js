'use strict';
const marked = require('marked');

/** The HTML of a note a visitor is writing. HTML of their own is not let through. */
exports.preview = (text) => marked(text, { sanitize: true });
