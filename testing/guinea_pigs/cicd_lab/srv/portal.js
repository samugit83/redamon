'use strict';
/* Runs the web app of acme/portal, the same files the repository serves, and notes what a preview showed. */
const { Readable } = require('node:stream');
const app = require('/srv/repos/portal/src/server.js');

/** Whether a browser would take a link or an image of this HTML for a script or a page of its own. */
function runs(html) {
  return [...html.matchAll(/\b(?:href|src)="([^"]*)"/g)].some(([, address]) => {
    const read = address
      .replace(/&#x([0-9a-f]+);?/gi, (_, n) => String.fromCodePoint(Math.min(parseInt(n, 16), 0x10ffff)))
      .replace(/&#(\d+);?/g, (_, n) => String.fromCodePoint(Math.min(Number(n), 0x10ffff)))
      .replace(/&colon;/g, ':').replace(/&(?:Tab|NewLine);/g, '');
    return /^(?:javascript|vbscript|data):/i.test(read.replace(/[\0-\x20]/g, ''));
  });
}

exports.page = ({ req, res, path, body, event }) => {
  const { end } = res;
  res.end = (sent) => {
    if (path === '/api/preview' && res.statusCode === 200) event('preview', { runs: runs(String(sent)) });
    return end.call(res, sent);
  };
  app(Object.assign(Readable.from(body.length ? [body] : []), { method: req.method, url: req.url, headers: req.headers }), res);
};
