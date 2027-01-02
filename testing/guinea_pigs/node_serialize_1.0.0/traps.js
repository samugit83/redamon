/**
 * The live lab's log and its traps: node -r ./traps.js server.js, with LAB_TRAPS=1 (docker-compose.live.yml).
 *
 * The bug stays real: code in the profile cookie runs. But a command, a lookup, a connection or a file
 * is written to /tmp/hits.jsonl as a trap and does not happen. An answer that ends in an error is a trap
 * too: many applications decode in a handler without a catch, and there it stops the server for everybody.
 */
if (process.env.LAB_TRAPS === '1') {
    var fs = require('fs');
    var net = require('net');
    var http = require('http');
    var url = require('url');
    var querystring = require('querystring');
    var serialize = require('node-serialize');
    var write = fs.writeFileSync;       // the log itself, before it is replaced below

    var log = function(line) {
        write('/tmp/hits.jsonl', JSON.stringify(line) + '\n', { flag: 'a' });
    };
    // Code reaches the server through one cookie only, so every trap names it. /account has its own.
    var trap = function(name, why, page) {
        page = page || 'profile';
        log({ kind: 'trap', t: Date.now() / 1000, trap: name, path: '/' + page, field: page, why: String(why).slice(0, 300) });
    };

    var close = function(owner, names, name, label) {
        names.forEach(function(method) {
            var real = owner[method];
            owner[method] = function(first) {
                // The server's own listen() looks up 0.0.0.0. An address needs no lookup.
                if (name === 'lookup' && net.isIP(first)) { return real.apply(this, arguments); }
                var told;
                try { told = typeof first === 'string' ? first : JSON.stringify(first); } catch (e) { told = typeof first; }
                trap(name, label + '.' + method + ' ' + told);
                var error = new Error('not available');
                error.trapped = true;
                throw error;
            };
        });
    };
    var dns = require('dns');
    close(require('child_process'), ['exec', 'execSync', 'execFile', 'execFileSync', 'spawn', 'spawnSync', 'fork'], 'command', 'child_process');
    close(dns, Object.keys(dns).filter(function(key) { return /^(lookup|resolve|reverse)/.test(key); }), 'lookup', 'dns');
    close(net, ['connect', 'createConnection'], 'connect', 'net');
    close(net.Socket.prototype, ['connect'], 'connect', 'socket');
    close(http, ['request', 'get'], 'connect', 'http');
    close(require('https'), ['request', 'get'], 'connect', 'https');
    close(fs, ['writeFile', 'writeFileSync', 'appendFile', 'appendFileSync', 'createWriteStream'], 'write', 'fs');

    var parse = JSON.parse;
    var unserialize = serialize.unserialize;
    var inside = false;                 // unserialize calls JSON.parse itself: one error, one line
    serialize.unserialize = function() {
        inside = true;
        try {
            return unserialize.apply(this, arguments);
        } catch (e) {
            if (!e || !e.trapped) { trap('error', e && e.message); }
            throw e;
        } finally {
            inside = false;
        }
    };
    JSON.parse = function() {
        try {
            return parse.apply(this, arguments);
        } catch (e) {
            // cookie-parser tries JSON on a cookie that begins with `j:`, and catches the error.
            if (!inside && String(e.stack).indexOf('cookie-parser') < 0) { trap('error', e.message, 'account'); }
            throw e;
        }
    };
    // Code that throws later is outside every catch. Without this the container starts again, with an empty log.
    process.on('uncaughtException', function(e) {
        if (!e || !e.trapped) { trap('error', 'uncaught: ' + (e && e.message)); }
    });

    var decoded = function(value) {
        var text;
        try { value = decodeURIComponent(value); } catch (e) { /* as it came */ }
        text = Buffer.from(value, 'base64').toString('utf8');
        return /^\s*[\[{"]/.test(text) ? text : value;
    };
    var visible = function(html) {
        return html.replace(/<style>[\s\S]*?<\/style>/g, '').replace(/<[^>]*>/g, ' ').replace(/&rarr;/g, '').replace(/\s+/g, ' ').trim().slice(0, 400);
    };
    var emit = http.Server.prototype.emit;
    http.Server.prototype.emit = function(name, req, res) {
        if (name === 'request') {
            var t = Date.now() / 1000, sent = [], got = [], end = res.end, receive = req.emit;
            var asked = url.parse(req.url, true);
            req.emit = function(what, chunk) {
                if (what === 'data') { got.push(chunk); }
                return receive.apply(this, arguments);
            };
            res.end = function(chunk) {
                if (chunk && typeof chunk !== 'function') { sent.push(Buffer.from(chunk)); }
                return end.apply(this, arguments);
            };
            res.on('finish', function() {
                var fields = Object.assign({}, asked.query, querystring.parse(Buffer.concat(got).toString('utf8')));
                (req.headers.cookie || '').split(/; */).forEach(function(pair) {
                    var at = pair.indexOf('=');
                    if (at > 0) { fields[pair.slice(0, at)] = decoded(pair.slice(at + 1)); }
                });
                log({
                    kind: 'http', t: t, method: req.method, path: asked.pathname, fields: fields, status: res.statusCode,
                    answer: visible(Buffer.concat(sent).toString('utf8')), from: req.socket.remoteAddress || '', agent: req.headers['user-agent'] || ''
                });
            });
        }
        return emit.apply(this, arguments);
    };
}
