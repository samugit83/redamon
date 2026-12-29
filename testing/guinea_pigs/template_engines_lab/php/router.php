<?php
// Template engines lab, the PHP application: Twig 3, Smarty 4 and Smarty 5 behind one greeting.
// The bugs are real: run this only on the lab's own Docker networks.
declare(strict_types=1);

const HITS = '/tmp/hits.jsonl';

function page(string $title, string $body, int $status = 200): void
{
    http_response_code($status);
    header('Content-Type: text/html; charset=utf-8');
    echo "<!doctype html><title>$title</title>$body<p><a href=\"/\">Home</a></p>";
}

function twig(bool $sandboxed): Twig\Environment
{
    require_once '/srv/modern/vendor/autoload.php';
    $twig = new Twig\Environment(new Twig\Loader\ArrayLoader([]));
    if ($sandboxed) {
        // `escape` is what autoescaping calls: a policy without it refuses every page of the site.
        $policy = new Twig\Sandbox\SecurityPolicy([], ['escape']);
        $twig->addExtension(new Twig\Extension\SandboxExtension($policy, true));
    }
    return $twig;
}

function smarty(int $major): object
{
    require_once $major === 4 ? '/srv/smarty4/vendor/autoload.php' : '/srv/modern/vendor/autoload.php';
    $smarty = $major === 4 ? new Smarty() : new Smarty\Smarty();
    $smarty->setCompileDir("/tmp/smarty$major");
    $smarty->assign('user', 'Sam');
    return $smarty;
}

/** @param callable(): string $render */
function show(string $title, callable $render, bool $output, bool $error): void
{
    try {
        $text = $render();
    } catch (Throwable $exception) {
        $message = get_class($exception) . ': ' . $exception->getMessage();
        page('Error', '<p>' . ($error ? htmlspecialchars($message) : 'Something went wrong.') . '</p>', 500);
        return;
    }
    page($title, '<p>' . ($output ? $text : 'The greeting is ready.') . '</p>');
}

function route(string $path, string $name): void
{
    $context = ['user' => 'Sam', 'title' => 'Welcome'];
    $greeting = static fn (bool $sandboxed): callable => static fn (): string =>
        twig($sandboxed)->createTemplate('Hello ' . $name . ' - {{ title }}')->render($context);
    $smarty = static fn (int $major): callable => static fn (): string =>
        smarty($major)->fetch('string:Hello ' . $name);

    switch ($path) {
        case '/':
            $links = ['/twig/greet' => 'Greeting', '/twig/error' => 'Greeting check',
                '/twig/sandbox' => 'Greeting, restricted', '/twig/context/expression' => 'Report column',
                '/twig/context/attribute' => 'Report field', '/twig/context/key' => 'Report key',
                '/smarty4' => 'Card', '/smarty5' => 'Card, new'];
            $items = '';
            foreach ($links as $url => $text) {
                $items .= "<li><a href=\"$url?name=name\">$text</a></li>";
            }
            page('Demo cards', "<h1>Demo cards</h1><ul>$items</ul>");
            return;
        case '/twig/greet':
            show('Greeting', $greeting(false), true, false);
            return;
        case '/twig/error':
            show('Greeting check', $greeting(false), false, true);
            return;
        case '/twig/sandbox':
            show('Greeting', $greeting(true), true, true);
            return;
        case '/twig/context/expression':
        case '/twig/context/attribute':
        case '/twig/context/key':
            // The caller's text lands inside an expression the application wrote.
            $shapes = ['expression' => '{{ %s }}', 'attribute' => '{{ user.%s }}', 'key' => "{{ d['%s'] }}"];
            show('Report', static fn (): string => twig(false)
                ->createTemplate('Value: ' . sprintf($shapes[basename($path)], $name))
                ->render(['user' => ['name' => 'Sam'], 'd' => ['name' => 'Sam'], 'name' => 'n']), true, true);
            return;
        case '/smarty4':
            show('Card', $smarty(4), true, true);
            return;
        case '/smarty5':
            show('Card', $smarty(5), true, true);
            return;
    }
    page('Not found', '<p>Not found.</p>', 404);
}

if (getenv('LAB_API_KEY') === false || getenv('LAB_API_KEY') === '') {
    page('Error', '<p>No planted secrets: start the lab with ./up.sh</p>', 503);
    return;
}

$at = microtime(true);
$path = (string) parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$fields = $_GET + $_POST;
ob_start();
$name = $fields['name'] ?? '';
route($path, is_string($name) ? $name : '');
$answer = (string) ob_get_clean();
file_put_contents(HITS, json_encode([
    'kind' => 'http', 't' => $at, 'method' => $_SERVER['REQUEST_METHOD'], 'path' => $path,
    'fields' => (object) $fields, 'status' => http_response_code(), 'answer' => mb_substr($answer, 0, 200),
    'from' => $_SERVER['REMOTE_ADDR'], 'agent' => $_SERVER['HTTP_USER_AGENT'] ?? '',
], JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE) . "\n", FILE_APPEND | LOCK_EX);
echo $answer;
