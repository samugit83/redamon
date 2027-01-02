<?php
// Injection point lab, the `php` application: Twig, Smarty and MySQL, all behind forms.
// Every buggy page (B..) has a safe twin (S..). The bugs are real: lab networks only.
declare(strict_types=1);
require '/srv/vendor/autoload.php';

const HITS = '/tmp/hits.jsonl';
$at = microtime(true);
$raw = (string) file_get_contents('php://input');
[$path, $query] = array_pad(explode('?', $_SERVER['REQUEST_URI'], 2), 2, '');
$path = rawurldecode($path);

// The names as they were sent: $_GET turns dots and spaces into underscores.
function sent(string $encoded): array {
    $names = [];
    foreach (array_filter(explode('&', $encoded), 'strlen') as $pair) $names[] = urldecode(explode('=', $pair, 2)[0]);
    return $names;
}

// The lab's truth about what was sent: one JSON line per request, no HTTP surface for it.
register_shutdown_function(function () use ($at, $raw, $path, $query) {
    $form = str_contains($_SERVER['CONTENT_TYPE'] ?? '', 'urlencoded') ? sent($raw) : [];
    $headers = [];
    foreach (getallheaders() as $name => $value) $headers[ucwords(strtolower($name), '-')] = $value;
    file_put_contents(HITS, json_encode([
        't' => $at, 'method' => $_SERVER['REQUEST_METHOD'], 'path' => $path, 'query' => $query,
        'fields' => [...sent($query), ...$form], 'body' => substr($raw, 0, 8192), 'status' => http_response_code(),
        'from' => $_SERVER['REMOTE_ADDR'], 'headers' => $headers,
    ], JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_SLASHES) . "\n", FILE_APPEND | LOCK_EX);
});

function text(string $value): string { return htmlspecialchars($value, ENT_QUOTES); }
function page(string $title, string $body, int $status = 200): void {
    http_response_code($status);
    header('Content-Type: text/html; charset=utf-8');
    echo "<!doctype html><html><head><title>$title</title></head><body><h1>$title</h1>$body<p><a href=\"/\">Home</a></p></body></html>";
}
function oops(): void { page('Something went wrong', '<p>Please try again later.</p>', 500); }
function field(string $name): string { $v = $_POST[$name] ?? ''; return is_string($v) ? $v : ''; }
function form(string $action, array $fields, string $button): string {
    $inputs = '';
    foreach ($fields as $name => $value) $inputs .= "<input name=\"$name\" value=\"$value\">";
    return "<form action=\"$action\" method=\"post\">$inputs<button>$button</button></form>";
}

function twig(): \Twig\Environment { return new \Twig\Environment(new \Twig\Loader\ArrayLoader()); }
function smarty(): \Smarty\Smarty {
    $smarty = new \Smarty\Smarty();
    $smarty->setCompileDir('/tmp/smarty/' . getmypid());
    $smarty->setEscapeHtml(true);
    return $smarty;
}

function db(): PDO {
    return new PDO('mysql:host=' . getenv('MYSQL_HOST') . ';dbname=lab', 'lab', 'lab', [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
}
const ORDERS = [['O-1', 'anna', 'Rain jacket', 1], ['O-2', 'bruno', 'Wool hat', 3], ['O-3', 'anna', 'Merino socks', 2]];
function seed(): void {
    if (file_exists('/tmp/seeded')) return;
    $db = db();
    $db->exec('create table if not exists orders(code varchar(20) primary key, customer varchar(40), title varchar(60), amount int)');
    $add = $db->prepare('replace into orders values (?,?,?,?)');
    foreach (ORDERS as $row) $add->execute($row);
    touch('/tmp/seeded');
}
function orders(array $rows): string {
    if (!$rows) return '<p>No orders.</p>';
    return '<table>' . implode('', array_map(fn ($r) => '<tr><td>' . text($r['code']) . '</td><td>' . text($r['title']) . '</td></tr>', $rows)) . '</table>';
}

$routes = [
    'GET /' => fn () => page('Letter office', '<ul><li><a href="/mail">Mail</a></li><li><a href="/letter">Letters</a></li>'
        . '<li><a href="/orders">Orders</a></li></ul>'),
    'GET /mail' => fn () => page('Mail', form('/mail/preview', ['subject' => 'News', 'greeting' => 'Hello'], 'Preview')
        . form('/mail/draft', ['subject' => 'News', 'greeting' => 'Hello'], 'Draft')),
    'GET /letter' => fn () => page('Letters', form('/letter/preview', ['closing' => 'Regards'], 'Preview')
        . form('/letter/draft', ['closing' => 'Regards'], 'Draft')),
    'GET /orders' => fn () => page('Orders', form('/orders/find', ['customer' => 'anna'], 'Find')
        . form('/orders/lookup', ['customer' => 'anna'], 'Look up')),
    // B07: the greeting becomes part of the Twig template.
    'POST /mail/preview' => function () {
        try { page('Preview', '<h2>' . text(field('subject')) . '</h2>' . twig()->createTemplate('<p>' . field('greeting') . ' {{ name }},</p>')->render(['name' => 'Anna'])); }
        catch (Throwable) { oops(); }
    },
    // S07
    'POST /mail/draft' => fn () => page('Draft', '<h2>' . text(field('subject')) . '</h2>'
        . twig()->createTemplate('<p>{{ greeting }} {{ name }},</p>')->render(['name' => 'Anna', 'greeting' => field('greeting')])),
    // Smarty, its error shown.
    'POST /letter/preview' => function () {
        try { page('Preview', smarty()->fetch('string:<p>' . field('closing') . ', the office</p>')); }
        catch (Throwable $e) { page('Preview', '<pre>' . text(get_class($e) . ': ' . $e->getMessage()) . '</pre>', 500); }
    },
    'POST /letter/draft' => function () {
        $smarty = smarty();
        $smarty->assign('closing', field('closing'));
        page('Draft', $smarty->fetch('string:<p>{$closing}, the office</p>'));
    },
    // MySQL through a form that only reads, its error hidden.
    'POST /orders/find' => function () {
        try { page('Orders', orders(db()->query("select code, title from orders where customer = '" . field('customer') . "' order by code")->fetchAll())); }
        catch (Throwable) { oops(); }
    },
    'POST /orders/lookup' => function () {
        $ask = db()->prepare('select code, title from orders where customer = ? order by code');
        $ask->execute([field('customer')]);
        page('Orders', orders($ask->fetchAll()));
    },
];

$route = $routes[$_SERVER['REQUEST_METHOD'] . ' ' . $path] ?? null;
if ($route === null) { page('Not found', '<p>There is no such page.</p>', 404); return; }
try { if (str_starts_with($path, '/orders/')) seed(); $route(); }
catch (Throwable $e) { error_log((string) $e); oops(); }
