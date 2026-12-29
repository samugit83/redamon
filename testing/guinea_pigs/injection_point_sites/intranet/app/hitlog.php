<?php
// Request log and call counters.

const HITS = '/tmp/hits.jsonl';
const CALLS = '/tmp/calls.json';

function log_hit(): void
{
    $uri = $_SERVER['REQUEST_URI'] ?? '/';
    [$path, $query] = array_pad(explode('?', $uri, 2), 2, '');
    $body = file_get_contents('php://input');
    if ($body === '' && $_POST) {
        $body = http_build_query($_POST);
    }
    $names = [];
    foreach (explode('&', $query) as $pair) {
        if ($pair !== '') {
            $names[] = urldecode(explode('=', $pair, 2)[0]);
        }
    }
    $names = array_merge($names, array_map('strval', array_keys($_POST)));
    if (!$_POST && $body !== '' && is_array($data = json_decode($body, true))) {
        $names = array_merge($names, array_map('strval', array_keys($data)));
    }
    $time = (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Y-m-d\TH:i:s.vP');
    $line = json_encode([
        'time' => $time,
        'method' => $_SERVER['REQUEST_METHOD'],
        'path' => $path,
        'query' => $query,
        'fields' => array_values(array_unique($names)),
        'body' => substr($body, 0, 65536),
        'headers' => (object) getallheaders(),
    ], JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    file_put_contents(HITS, $line . "\n", FILE_APPEND | LOCK_EX);
}

/** Adds one call, or only creates the file when there is no name. */
function count_call(?string $name): void
{
    $file = fopen(CALLS, 'c+');
    flock($file, LOCK_EX);
    $counts = json_decode(stream_get_contents($file), true)
        ?: ['login' => 0, 'logout' => 0, 'delete' => 0, 'payment' => 0, 'password_reset' => 0];
    if ($name !== null) {
        $counts[$name]++;
    }
    ftruncate($file, 0);
    rewind($file);
    fwrite($file, json_encode($counts));
    fclose($file);
}
