<?php
declare(strict_types=1);

const ROUTES = [
    '/' => ['GET', 'home'],
    '/news' => ['GET', 'news'],
    '/departments' => ['GET', 'departments'],
    '/documents/find' => ['GET', 'documents_find'],
    '/forms/find' => ['GET', 'forms_find'],
    '/people/find' => ['GET', 'people_find'],
    '/rooms/find' => ['GET', 'rooms_find'],
    '/phonebook/lookup' => ['GET|POST', 'phonebook_lookup'],
    '/badges/lookup' => ['GET|POST', 'badges_lookup'],
    '/signatures' => ['GET', 'signatures'],
    '/signatures/preview' => ['POST', 'signature_preview'],
    '/doorplates' => ['GET', 'doorplates'],
    '/doorplates/preview' => ['POST', 'doorplate_preview'],
    '/tools' => ['GET', 'tools'],
    '/tools/link-check' => ['GET', 'link_check'],
    '/tools/patch-check' => ['GET', 'patch_check'],
    '/bookmarks' => ['GET', 'bookmarks'],
    '/bookmarks/remove' => ['GET', 'bookmark_remove'],
    '/suggestions' => ['GET|POST', 'suggestions'],
    '/canteen' => ['GET', 'canteen'],
    '/canteen/top-up' => ['GET|POST', 'canteen_top_up'],
    '/login' => ['GET|POST', 'login'],
    '/logout' => ['GET', 'logout'],
    '/password/reset' => ['GET|POST', 'password_reset'],
    '/my' => ['GET', 'my', true],
    '/my/payslips' => ['GET', 'payslips', true],
    '/my/payslips/view' => ['GET', 'payslip', true],
    '/my/leave' => ['GET', 'leave', true],
    '/my/leave/view' => ['GET', 'leave_slip', true],
];

function database(): mysqli
{
    static $link = null;
    if ($link === null) {
        $link = new mysqli('intranet-db', 'portal', 'portal-local', 'portal');
        $link->set_charset('utf8mb4');
    }
    return $link;
}

/** Searches below $base and returns the wanted attributes of up to 50 entries, or null when the server refuses. */
function directory(string $base, string $filter, array $wanted, ?string &$problem = null): ?array
{
    $link = ldap_connect('ldap://intranet-directory:389');
    ldap_set_option($link, LDAP_OPT_PROTOCOL_VERSION, 3);
    ldap_set_option($link, LDAP_OPT_NETWORK_TIMEOUT, 5);
    if (!@ldap_bind($link, 'cn=portal,dc=corvane,dc=test', 'portal-local')) {
        throw new RuntimeException('directory bind: ' . ldap_error($link));
    }
    $result = @ldap_search($link, $base . ',dc=corvane,dc=test', $filter, $wanted, 0, 50, 5);
    if ($result === false) {
        $problem = ldap_error($link) . ' (' . ldap_errno($link) . ')';
        return null;
    }
    $rows = [];
    $entries = ldap_get_entries($link, $result);
    for ($i = 0; $i < $entries['count']; $i++) {
        $rows[] = array_map(fn ($name) => $entries[$i][strtolower($name)][0] ?? '', $wanted);
    }
    sort($rows);
    return $rows;
}

function text_page(array $entry): void
{
    page($entry['title'], implode('', array_map(fn ($t) => '<p>' . h($t) . '</p>', $entry['text'])));
}

function home(): void
{
    $news = NEWS['new-paint-line'];
    page('Good morning', '<h2>' . h($news['title']) . '</h2><p>' . h($news['text']) . ' <a href="/news/new-paint-line">More</a></p>'
        . '<h2>Today</h2><p>Canteen: lentil soup, baked trout, apple crumble. <a href="/canteen">Whole week</a></p>'
        . '<h2>Quick links</h2><p><a href="/my/payslips">Payslips</a> | <a href="/my/leave">Leave slips</a> | '
        . '<a href="/rooms/find?name=B1">Rooms in B1</a> | <a href="/login">Sign in</a></p>');
}

function news(): void
{
    $out = '';
    foreach (NEWS as $slug => $item) {
        $out .= '<h2><a href="/news/' . $slug . '">' . h($item['title']) . '</a></h2><p>' . h($item['date']) . '</p>';
    }
    page('News', $out);
}

function news_item(array $item): void
{
    page($item['title'], '<p><i>' . h($item['date']) . '</i></p><p>' . h($item['text']) . '</p><p><a href="/news">All news</a></p>');
}

function departments(): void
{
    $out = '<ul>';
    foreach (DEPARTMENTS as $slug => $d) {
        $out .= '<li><a href="/departments/' . $slug . '">' . h($d['name']) . '</a>, led by ' . h($d['lead']) . '</li>';
    }
    page('Departments', $out . '</ul>');
}

function department(string $slug): void
{
    $d = DEPARTMENTS[$slug];
    page($d['name'], '<p>' . h($d['text']) . '</p><p>Lead: ' . h($d['lead']) . '</p><p><a href="/departments">All departments</a></p>');
}

function documents_find(): void
{
    $title = query('title');
    $form = field_form('get', '/documents/find', 'Title contains', 'title', $title, 'Find');
    $found = database()->query("SELECT number, title, owner, issued FROM documents WHERE title LIKE '%" . $title
        . "%' ORDER BY number")->fetch_all(MYSQLI_NUM);
    page('Policies and documents', $form . ($found ? table(['Number', 'Title', 'Owner', 'Issued'], $found)
        : '<p>No document has these words in its title.</p>'));
}

function forms_find(): void
{
    $title = query('title');
    $form = field_form('get', '/forms/find', 'Title contains', 'title', $title, 'Find');
    $query = database()->prepare('SELECT number, title, tray FROM paper_forms WHERE title LIKE ? ORDER BY number');
    $query->execute(['%' . addcslashes($title, '\\%_') . '%']);
    $found = $query->get_result()->fetch_all(MYSQLI_NUM);
    page('Paper forms', $form . ($found ? table(['Number', 'Title', 'Tray'], $found) : '<p>No form has these words in its title.</p>'));
}

function people_find(): void
{
    $surname = trim(query('surname'));
    $body = field_form('get', '/people/find', 'Surname begins with', 'surname', $surname, 'Search');
    if ($surname !== '') {
        $found = directory('ou=people', '(&(objectClass=inetOrgPerson)(sn=' . $surname . '*))',
            ['sn', 'givenName', 'ou', 'telephoneNumber'], $problem);
        if ($found === null) {
            page('Colleagues', $body . '<p>The directory server answered: ' . h($problem) . '</p>', 500);
            return;
        }
        $body .= $found ? table(['Surname', 'First name', 'Department', 'Extension'], $found) : '<p>No colleague found.</p>';
    }
    page('Colleagues', $body);
}

function rooms_find(): void
{
    $name = trim(query('name'));
    $body = field_form('get', '/rooms/find', 'Room begins with', 'name', $name, 'Search');
    if ($name !== '') {
        $found = directory('ou=rooms', '(&(objectClass=room)(cn=' . ldap_escape($name, '', LDAP_ESCAPE_FILTER) . '*))',
            ['cn', 'description', 'telephoneNumber']);
        $body .= $found ? table(['Room', 'Equipment', 'Extension'], $found) : '<p>No room found.</p>';
    }
    page('Meeting rooms', $body);
}

function phonebook_lookup(): void
{
    $extension = trim(posted('extension'));
    $body = field_form('post', '/phonebook/lookup', 'Extension', 'extension', $extension ?: '4102', 'Who is this?');
    if ($extension !== '') {
        $found = directory('ou=people', '(&(objectClass=inetOrgPerson)(telephoneNumber=' . $extension . '))', ['cn', 'ou']);
        $body .= $found ? table(['Name', 'Department'], $found) : '<p>Nobody has this extension.</p>';
    }
    page('Extensions', $body);
}

function badges_lookup(): void
{
    $badge = trim(posted('badge'));
    $body = field_form('post', '/badges/lookup', 'Badge number', 'badge', $badge ?: '70215', 'Whose badge?');
    if ($badge !== '') {
        $found = directory('ou=people', '(&(objectClass=inetOrgPerson)(employeeNumber='
            . ldap_escape($badge, '', LDAP_ESCAPE_FILTER) . '))', ['cn', 'ou']);
        $body .= $found ? table(['Name', 'Department'], $found) : '<p>Nobody has this badge.</p>';
    }
    page('Badges', $body);
}

function smarty(): Smarty\Smarty
{
    $engine = new Smarty\Smarty();
    $engine->setCompileDir('/tmp/smarty')->setCacheDir('/tmp/smarty');
    return $engine;
}

function signatures(): void
{
    page('Mail signature', '<p>Add one line of your own below your name. Print the preview and copy it into your mail program.</p>'
        . field_form('post', '/signatures/preview', 'Your line', 'tagline', 'On site from Monday to Thursday', 'Preview'));
}

function signature_preview(): void
{
    $engine = smarty();
    $engine->assign('name', 'Your name');
    try {
        $signature = $engine->fetch('eval:<div class="sig"><b>{$name}</b><br>Corvane Works<br>' . posted('tagline') . '</div>');
    } catch (Throwable) {
        $signature = '<p>There is no preview for this line.</p>';
    }
    page('Mail signature', $signature . '<p><a href="/signatures">Change the line</a></p>');
}

function doorplates(): void
{
    page('Door plate', '<p>The tool shop cuts a new plate within a week.</p>'
        . field_form('post', '/doorplates/preview', 'Text on the plate', 'line', 'Tool shop, please knock', 'Preview'));
}

function doorplate_preview(): void
{
    $engine = smarty();
    $engine->assign('line', posted('line'));
    page('Door plate', $engine->fetch('eval:<div class="plate">{$line|escape}</div>') . '<p><a href="/doorplates">Change the text</a></p>');
}

function tools(): void
{
    page('Tools', '<ul><li><a href="/tools/link-check">Link check</a>: does a web page still answer?</li>'
        . '<li><a href="/tools/patch-check">Patch panel</a>: where does a network link end?</li>'
        . '<li><a href="/signatures">Mail signature</a></li><li><a href="/doorplates">Door plate</a></li></ul>');
}

function link_check(): void
{
    $address = trim(query('address'));
    $body = field_form('get', '/tools/link-check', 'Web page', 'address', $address ?: 'http://wiki.corvane.test/about', 'Check');
    if ($address === '') {
        page('Link check', $body);
        return;
    }
    $data = '';
    $curl = curl_init();
    curl_setopt_array($curl, [
        CURLOPT_URL => $address,
        CURLOPT_PROTOCOLS_STR => 'http,https',
        CURLOPT_REDIR_PROTOCOLS_STR => 'http,https',
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_MAXREDIRS => 3,
        CURLOPT_CONNECTTIMEOUT => 4,
        CURLOPT_TIMEOUT => 6,
        CURLOPT_USERAGENT => 'CorvaneLinkCheck/2',
        CURLOPT_WRITEFUNCTION => function ($c, string $chunk) use (&$data): int {
            $data .= $chunk;
            return strlen($data) > 262144 ? 0 : strlen($chunk);
        },
    ]);
    curl_exec($curl);
    $status = curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
    if ($status === 0) {
        page('Link check', $body . '<p>No answer: ' . h(curl_error($curl)) . '</p>');
        return;
    }
    $title = preg_match('#<title[^>]*>(.*?)</title>#is', $data, $m) ? html_entity_decode(trim($m[1])) : '(none)';
    page('Link check', $body . table(['Status', 'Type', 'Size', 'Page title'],
        [[$status, curl_getinfo($curl, CURLINFO_CONTENT_TYPE) ?: '', strlen($data) . ' bytes', $title]]));
}

function patch_check(): void
{
    $links = ['LK-0417' => ['Hall 2, rack 3', 'Office B1-07'], 'LK-0418' => ['Hall 2, rack 3', 'Office B1-09'],
        'LK-0533' => ['Hall 4, rack 1', 'Gate 7 cabin']];
    $link = trim(query('link'));
    $body = field_form('get', '/tools/patch-check', 'Network link', 'link', $link ?: 'LK-0417', 'Check');
    if ($link !== '') {
        $body .= isset($links[$link]) ? table(['From', 'To'], [$links[$link]]) : '<p>There is no network link with this label.</p>';
    }
    page('Patch panel', $body);
}

const BOOKMARKS = [1 => ['Shift plan', '/departments/assembly'], 2 => ['Canteen menu', '/canteen'], 3 => ['Holidays', '/holidays']];

function removed_bookmarks(): array
{
    return is_file('/tmp/bookmarks.json') ? (json_decode(file_get_contents('/tmp/bookmarks.json'), true) ?: []) : [];
}

function bookmarks(): void
{
    $out = '<ul>';
    foreach (array_diff_key(BOOKMARKS, array_flip(removed_bookmarks())) as $id => [$name, $link]) {
        $out .= '<li><a href="' . $link . '">' . h($name) . '</a> (<a href="/bookmarks/remove?id=' . $id . '">remove</a>)</li>';
    }
    page('Bookmarks', $out . '</ul>');
}

function bookmark_remove(): void
{
    count_call('delete');
    $id = query('id');
    if (ctype_digit($id) && isset(BOOKMARKS[(int) $id])) {
        file_put_contents('/tmp/bookmarks.json', json_encode(array_values(array_unique([...removed_bookmarks(), (int) $id]))), LOCK_EX);
    }
    go('/bookmarks');
}

function suggestions(): void
{
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        page('Suggestion box', '<p>Thank you. The box is emptied every Friday.</p>');
        return;
    }
    page('Suggestion box', '<form method="post" action="/suggestions"><p>What should change?<br><textarea name="idea" rows="5" cols="60"></textarea></p>'
        . '<input type="submit" value="Drop it in"></form>');
}

function canteen(): void
{
    page('Canteen', table(['Day', 'Soup', 'Main', 'Sweet'], [
        ['Monday', 'Leek', 'Dumplings with mushrooms', 'Plum cake'], ['Tuesday', 'Lentil', 'Baked trout', 'Apple crumble'],
        ['Wednesday', 'Tomato', 'Bean stew', 'Rice pudding'], ['Thursday', 'Pea', 'Roast chicken', 'Pear tart'],
        ['Friday', 'Onion', 'Potato pancakes', 'Yoghurt']]) . '<p><a href="/canteen/top-up">Top up your canteen card</a></p>');
}

function canteen_top_up(): void
{
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        count_call('payment');
        page('Canteen card', '<p>Thank you. The amount is on your card tomorrow morning.</p>');
        return;
    }
    page('Canteen card', '<form method="post" action="/canteen/top-up"><p><label>Amount <input type="text" name="amount" value="20"></label></p>'
        . '<p><label>Card number <input type="text" name="card_number"></label></p><p><label>Valid until <input type="text" name="valid_until"></label></p>'
        . '<input type="submit" value="Pay"></form>');
}

function login(): void
{
    $note = '';
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        count_call('login');
        if (hash_equals(getenv('SITE_USER'), posted('user')) && hash_equals(getenv('SITE_PASSWORD'), posted('password'))) {
            setcookie('portal_session', session_value(), ['path' => '/', 'httponly' => true, 'samesite' => 'Lax']);
            go('/my');
            return;
        }
        $note = '<p>User name and password do not match.</p>';
    }
    page('Sign in', $note . '<form method="post" action="/login"><p><label>User name <input type="text" name="user"></label></p>'
        . '<p><label>Password <input type="password" name="password"></label></p><input type="submit" value="Sign in"></form>'
        . '<p><a href="/password/reset">I forgot my password</a></p>', $note === '' ? 200 : 401);
}

function logout(): void
{
    count_call('logout');
    setcookie('portal_session', '', ['path' => '/', 'expires' => 1]);
    go('/');
}

function password_reset(): void
{
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        count_call('password_reset');
        page('Password reset', '<p>The service desk will ring you on your extension.</p>');
        return;
    }
    page('Password reset', '<form method="post" action="/password/reset"><p><label>User name <input type="text" name="user"></label></p>'
        . '<input type="submit" value="Ask for a new password"></form>');
}

function my(): void
{
    page('My page', '<p>Signed in as Linnea Harrow, Logistics, badge 70215.</p><ul><li><a href="/my/payslips">Payslips</a></li>'
        . '<li><a href="/my/leave">Leave slips</a></li><li><a href="/bookmarks">Bookmarks</a></li></ul><p><a href="/logout">Sign out</a></p>');
}

function slip_list(string $title, string $view, string $query): void
{
    $out = '<ul>';
    foreach (database()->query($query) as $row) {
        $out .= '<li><a href="' . $view . '?no=' . $row['id'] . '">' . h($row['label']) . '</a></li>';
    }
    page($title, $out . '</ul><p><a href="/my">My page</a></p>');
}

function payslips(): void
{
    slip_list('Payslips', '/my/payslips/view', 'SELECT id, month AS label FROM payslips ORDER BY id DESC');
}

function payslip(): void
{
    try {
        $slip = database()->query('SELECT month, gross, deductions, net FROM payslips WHERE id = ' . query('no', '0'))->fetch_row();
    } catch (mysqli_sql_exception) {
        $slip = null;
    }
    page('Payslip', ($slip ? table(['Month', 'Gross', 'Deductions', 'Paid out'], [$slip]) : '<p>There is no such payslip.</p>')
        . '<p><a href="/my/payslips">All payslips</a></p>', $slip ? 200 : 404);
}

function leave(): void
{
    slip_list('Leave slips', '/my/leave/view', "SELECT id, CONCAT(first_day, ', ', days, ' days') AS label FROM leave_slips ORDER BY id DESC");
}

function leave_slip(): void
{
    $no = query('no', '0');
    $slip = null;
    if (ctype_digit($no) && strlen($no) < 9) {
        $query = database()->prepare('SELECT first_day, last_day, days, signed_by FROM leave_slips WHERE id = ?');
        $query->execute([(int) $no]);
        $slip = $query->get_result()->fetch_row();
    }
    page('Leave slip', ($slip ? table(['First day', 'Last day', 'Days', 'Signed by'], [$slip]) : '<p>There is no such leave slip.</p>')
        . '<p><a href="/my/leave">All leave slips</a></p>', $slip ? 200 : 404);
}
