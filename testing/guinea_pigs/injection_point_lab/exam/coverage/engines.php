<?php
// What Twig and Smarty do with the module's values. usage: engines.php <values.json> <out.json>
require '/srv/vendor/autoload.php';
$v = json_decode(file_get_contents($argv[1]), true);
$smarty = new \Smarty\Smarty();
$smarty->setCompileDir('/tmp/smarty');
$engines = [
    'Twig' => fn ($s) => (new \Twig\Environment(new \Twig\Loader\ArrayLoader()))->createTemplate($s)->render([]),
    'Smarty' => fn ($s) => $smarty->fetch('string:' . $s),
];
function used(callable $render, string $value): array {
    try { $text = $render('Hello ' . $value); return [str_contains($text, $value) ? 'same' : 'changed', $text]; }
    catch (Throwable $e) { return ['error', get_class($e) . ': ' . $e->getMessage()]; }
}
$out = [];
foreach ($engines as $name => $render) $out[$name] = [
    'works' => used($render, 'acme')[0] !== 'error', 'error' => used($render, $v['error']),
    'plain' => used($render, $v['plain'])[0],
    'changed' => array_map(fn ($x) => used($render, $x)[0], $v['changed']),
    'arithmetic' => array_values(array_filter($v['arithmetic'], fn ($x) => str_contains(used($render, $x)[1], $v['product']))),
];
file_put_contents($argv[2], json_encode($out, JSON_INVALID_UTF8_SUBSTITUTE));
