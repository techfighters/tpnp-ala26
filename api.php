<?php
/* Staff API for the Bar Examination Results page. Upload next to index.html. Needs PHP 7.4 or newer.
   The staff password is checked here, on the server. Only a salted hash of it is stored below. */
declare(strict_types=1);
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

const SALT = '1c635b90def9c58650ef01433331b0e4';
const PW_HASH = 'cb90ea8a011a3545a347b4f0c3f894f3b4171f479fd17a94dadd876902b25db1';
const ITER = 200000;

$priv = __DIR__ . '/private';
$draftFile = $priv . '/draft.php';   // private draft (the .php wrapper makes it unreadable from the web)
$failFile = $priv . '/fails.php';
$pubFile = __DIR__ . '/results.json'; // the only file the public page reads

function out(array $a, int $code = 200): void { http_response_code($code); echo json_encode($a, JSON_UNESCAPED_UNICODE); exit; }
function cut(string $s, int $n): string { return function_exists('mb_substr') ? mb_substr($s, 0, $n) : substr($s, 0, $n); }
function rd(string $f, array $def): array {
  if (!is_file($f)) return $def;
  $s = (string)file_get_contents($f); $p = strpos($s, "\n");
  $d = json_decode($p === false ? '' : substr($s, $p + 1), true);
  return is_array($d) ? $d : $def;
}
function wr(string $f, array $d): void {
  $t = $f . '.tmp';
  if (file_put_contents($t, "<?php http_response_code(403); exit; ?>\n" . json_encode($d, JSON_UNESCAPED_UNICODE), LOCK_EX) === false || !rename($t, $f))
    out(['error' => 'Could not save. Make the site folder writable by the web server.'], 500);
}
function saveAll(array &$st, string $draftFile, string $pubFile): void {
  if ($st['settings']['released']) $st['settings']['updatedAt'] = (int)(microtime(true) * 1000);
  wr($draftFile, $st);
  $s = $st['settings'];
  $pub = ['title' => $s['title'], 'total' => $s['total'], 'mark' => $s['mark'], 'released' => $s['released'], 'updatedAt' => $s['updatedAt'], 'eyebrow' => $s['eyebrow'], 'subtitle' => $s['subtitle'], 'notice' => $s['notice'], 'footer' => $s['footer'],
          'candidates' => $s['released'] ? array_values($st['candidates']) : []];
  $t = $pubFile . '.tmp';
  if (file_put_contents($t, json_encode($pub, JSON_UNESCAPED_UNICODE), LOCK_EX) === false || !rename($t, $pubFile))
    out(['error' => 'Could not write results.json. Make the site folder writable by the web server.'], 500);
  @chmod($pubFile, 0644);
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') out(['error' => 'POST only'], 405);
$raw = file_get_contents('php://input', false, null, 0, 2000001);
if ($raw === false || strlen($raw) > 2000000) out(['error' => 'Request too large'], 413);
$in = json_decode($raw, true);
if (!is_array($in)) out(['error' => 'Bad request'], 400);

if (!is_dir($priv)) { @mkdir($priv, 0755, true); @file_put_contents($priv . '/.htaccess', "Require all denied\n"); @file_put_contents($priv . '/index.html', ''); }
$lock = @fopen($priv . '/lock', 'c'); if ($lock) flock($lock, LOCK_EX);

// password check with throttling (5 wrong tries per IP per 15 minutes)
$ip = (string)($_SERVER['REMOTE_ADDR'] ?? '?'); $now = time();
$fails = rd($failFile, []);
$fails[$ip] = array_values(array_filter($fails[$ip] ?? [], fn($t) => $t > $now - 900));
if (count($fails[$ip]) >= 5) out(['error' => 'Too many wrong attempts. Try again in a few minutes.'], 429);
if (!hash_equals(PW_HASH, hash_pbkdf2('sha256', (string)($in['password'] ?? ''), SALT, ITER))) {
  $fails[$ip][] = $now; wr($failFile, $fails); out(['error' => 'Incorrect password.'], 401);
}
if (!empty($fails[$ip])) { unset($fails[$ip]); wr($failFile, $fails); }

$def = ['settings' => ['title' => 'Alliance of Legal Attorney', 'total' => null, 'mark' => 80, 'released' => false, 'updatedAt' => null, 'eyebrow' => '', 'subtitle' => '', 'notice' => '', 'footer' => ''], 'candidates' => []];
$st = rd($draftFile, $def);
if (!isset($st['settings']) || !is_array($st['settings'])) $st['settings'] = [];
$st['settings'] += $def['settings'];
if (!isset($st['candidates']) || !is_array($st['candidates'])) $st['candidates'] = [];

switch ((string)($in['action'] ?? '')) {
  case 'login':
    out(['ok' => true]);
  case 'draft':
    out(['settings' => $st['settings'], 'candidates' => array_values($st['candidates'])]);
  case 'upsert':
    $c = $in['item'] ?? null; if (!is_array($c)) out(['error' => 'Missing candidate'], 400);
    $no = cut(trim((string)($c['examNo'] ?? '')), 60); $name = cut(trim((string)($c['name'] ?? '')), 120);
    if ($no === '' || $name === '') out(['error' => 'Roll number and name are required'], 400);
    $r = $c['rating'] ?? null;
    if ($r !== null && (!is_numeric($r) || $r < 0 || $r > 100)) out(['error' => 'Average must be between 0 and 100'], 400);
    $st['candidates'][$no] = ['examNo' => $no, 'name' => $name, 'rating' => $r === null ? null : round((float)$r, 2), 'school' => cut(trim((string)($c['school'] ?? '')), 160)];
    saveAll($st, $draftFile, $pubFile); out(['ok' => true]);
  case 'delete':
    foreach ((array)($in['ids'] ?? []) as $id) unset($st['candidates'][(string)$id]);
    saveAll($st, $draftFile, $pubFile); out(['ok' => true]);
  case 'settings':
    $t = cut(trim((string)($in['title'] ?? '')), 120); if ($t !== '') $st['settings']['title'] = $t;
    $tot = $in['total'] ?? null; $st['settings']['total'] = ($tot === null || $tot === '') ? null : max(0, (int)$tot);
    $m = $in['mark'] ?? 80; $st['settings']['mark'] = is_numeric($m) ? max(0.0, min(100.0, (float)$m)) : 80;
    foreach (['eyebrow' => 120, 'subtitle' => 300, 'notice' => 2000, 'footer' => 300] as $k => $n) $st['settings'][$k] = cut(trim((string)($in[$k] ?? '')), $n);
    saveAll($st, $draftFile, $pubFile); out(['ok' => true]);
  case 'publish':
    $st['settings']['released'] = true; saveAll($st, $draftFile, $pubFile); out(['ok' => true]);
  case 'withdraw':
    $st['settings']['released'] = false; saveAll($st, $draftFile, $pubFile); out(['ok' => true]);
  default:
    out(['error' => 'Unknown action'], 400);
}
