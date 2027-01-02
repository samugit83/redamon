<?php
declare(strict_types=1);

function h(mixed $text): string
{
    return htmlspecialchars((string) $text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function page(string $title, string $body, int $status = 200): void
{
    http_response_code($status);
    header('Content-Type: text/html; charset=utf-8');
    $menu = '';
    foreach (MENU as $link => $name) {
        $menu .= '<a href="' . $link . '">' . $name . '</a>';
    }
    $side = '';
    foreach (SIDE as $heading => $links) {
        $side .= '<h3>' . $heading . '</h3>';
        foreach ($links as $link => $name) {
            $side .= '<a href="' . $link . '">' . $name . '</a>';
        }
    }
    echo '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>', h($title), ' - Corvane Works portal</title>',
        '<link rel="stylesheet" href="/assets/portal.css"></head><body>',
        '<div id="top"><a id="brand" href="/">Corvane Works</a><div id="menu">', $menu, '</div></div>',
        '<div id="wrap"><div id="side">', $side, '</div><div id="content"><h1>', h($title), '</h1>', $body, '</div></div>',
        '<div id="foot">Staff portal 7.3. Service desk: extension 4100. <a href="/about">About the portal</a></div></body></html>';
}

function go(string $where): void
{
    header('Location: ' . $where, true, 302);
}

function query(string $name, string $default = ''): string
{
    $value = $_GET[$name] ?? $default;
    return is_string($value) ? tidy($value) : '';
}

function posted(string $name): string
{
    $value = $_POST[$name] ?? '';
    return is_string($value) ? tidy($value) : '';
}

function tidy(string $text): string
{
    return str_replace("\0", '', mb_scrub($text, 'UTF-8'));
}

function table(array $head, array $rows): string
{
    $out = '<table><tr>';
    foreach ($head as $cell) {
        $out .= '<th>' . h($cell) . '</th>';
    }
    $out .= '</tr>';
    foreach ($rows as $row) {
        $out .= '<tr>';
        foreach ($row as $cell) {
            $out .= '<td>' . h($cell) . '</td>';
        }
        $out .= '</tr>';
    }
    return $out . '</table>';
}

function field_form(string $method, string $action, string $label, string $name, string $value, string $button): string
{
    return '<form method="' . $method . '" action="' . $action . '"><label>' . h($label) . ' <input type="text" name="'
        . $name . '" value="' . h($value) . '" size="40"></label> <input type="submit" value="' . h($button) . '"></form>';
}

function signed_in(): bool
{
    $sent = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
    if (hash_equals('Bearer ' . getenv('SITE_TOKEN'), $sent)) {
        return true;
    }
    $cookie = $_COOKIE['portal_session'] ?? '';
    return is_string($cookie) && $cookie !== '' && hash_equals(session_value(), $cookie);
}

function session_value(): string
{
    return hash_hmac('sha256', getenv('SITE_USER'), getenv('SITE_PASSWORD') . getenv('SITE_TOKEN'));
}
