<?php
declare(strict_types=1);

require '/srv/portal/vendor/autoload.php';
require __DIR__ . '/hitlog.php';
require __DIR__ . '/content.php';
require __DIR__ . '/layout.php';
require __DIR__ . '/pages.php';

log_hit();

$path = rawurldecode(explode('?', $_SERVER['REQUEST_URI'], 2)[0]);
$path = $path === '/' ? '/' : rtrim($path, '/');
$method = $_SERVER['REQUEST_METHOD'] === 'HEAD' ? 'GET' : $_SERVER['REQUEST_METHOD'];

try {
    if ($path === '/assets/portal.css') {
        header('Content-Type: text/css');
        readfile(__DIR__ . '/portal.css');
    } elseif (isset(ROUTES[$path])) {
        [$allowed, $view, $members] = ROUTES[$path] + [2 => false];
        if (!in_array($method, explode('|', $allowed), true)) {
            page('Not available', '<p>This address does not answer that kind of request.</p>', 405);
        } elseif ($members && !signed_in()) {
            go('/login');
        } else {
            $view();
        }
    } elseif (isset(PAGES[ltrim($path, '/')])) {
        text_page(PAGES[ltrim($path, '/')]);
    } elseif (preg_match('#^/news/([a-z-]+)$#D', $path, $m) && isset(NEWS[$m[1]])) {
        news_item(NEWS[$m[1]]);
    } elseif (preg_match('#^/departments/([a-z]+)$#D', $path, $m) && isset(DEPARTMENTS[$m[1]])) {
        department($m[1]);
    } else {
        page('Page not found', '<p>There is no such page on the portal.</p>', 404);
    }
} catch (Throwable $e) {
    error_log($path . ': ' . get_class($e) . ' ' . $e->getMessage());
    page('Page unavailable', '<p>The portal could not show this page. Please tell the service desk.</p>', 500);
}
