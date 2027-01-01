<?php
// Builds what the program in front asks for. It checks nothing: the front has done that.
$where = $_SERVER['REQUEST_URI'];
$reports = ['harbour-2026' => ['Harbour 2026', 12], 'tides-2026' => ['Tides 2026', 7], 'board-minutes' => ['Board minutes, confidential', 31]];
$badges = ['classic' => 'Classic badge', 'round' => 'Round badge', 'gold-staff' => 'Gold badge, staff'];
$types = ['pdf' => 'PDF document', 'txt' => 'Plain text', 'html' => 'Web page'];

function json(int $status, array $answer): void {
    http_response_code($status);
    header('Content-Type: application/json');
    echo json_encode($answer);
    exit;
}

function text(int $status, string $answer): void {
    http_response_code($status);
    echo $answer;
    exit;
}

if ($where === '/preview' || $where === '/estimate') {
    $db = new SQLite3(':memory:');
    $db->enableExceptions(true);
    try {
        $ask = $db->prepare("SELECT json_extract(?, '$.report')");
        $ask->bindValue(1, file_get_contents('php://input'), SQLITE3_TEXT);
        $report = (string) $ask->execute()->fetchArray(SQLITE3_NUM)[0];
    } catch (Exception $e) {
        json(400, ['error' => 'not readable']);
    }
    if (!isset($reports[$report])) json(404, ['error' => 'no such report']);
    header("X-Built: $report");
    [$title, $pages] = $reports[$report];
    json(200, $where === '/preview' ? ['title' => $title] : ['title' => $title, 'pages' => $pages]);
}

if ($where === '/badge') {
    $badge = $_POST['badge'] ?? '';
    if (!is_string($badge) || !isset($badges[$badge])) text(404, 'no such badge');
    header("X-Built: $badge");
    text(200, '<figure title="' . $badges[$badge] . '"></figure>');
}

if ($where === '/file') {
    $name = $_FILES['leaflet']['name'] ?? '';
    $end = is_string($name) ? strtolower(pathinfo($name, PATHINFO_EXTENSION)) : '';
    if (!isset($types[$end])) text(415, 'unknown type');
    header('X-Built: ' . preg_replace('/[^\w.-]/', '', $name));
    text(200, '<b data-type="' . $types[$end] . '"></b>');
}
text(404, 'nothing here');
