/*
 * NOTE: This file was sanitized on 2025-11-16.
 * Potentially sensitive literals (domains, emails, IPs, and secret-like assignments) were anonymized.
 * See docs/SECURITY.md for details.
 * Original filename: report_testtime_live.php
 */
require __DIR__ . '/../scripts/bootstrap_env.php';

#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * report_testtime_live.php — REGEN 2025-10-31 (NotifyEmails ignored)
 * Multi-tenant daily TIME SHEET emailer (yesterday vs today window),
 * mirroring your production emailer patterns — lock, logs, retries, UI.
 *
 * Works from both Web UI and CLI/cron.
 */

ini_set('display_errors', '0');
error_reporting(E_ALL);
mysqli_report(MYSQLI_REPORT_OFF);
mb_internal_encoding('UTF-8');
set_time_limit(0);
umask(0002);

// Timezone with safe fallback (ALL Chicago)
(function () {
    $tz = 'America/Chicago';
    try { if (!@date_default_timezone_set($tz)) date_default_timezone_set('UTC'); }
    catch (Throwable $e) { date_default_timezone_set('UTC'); }
})();

if (PHP_SAPI !== 'cli') { session_start(); }

/* ------------------------------------------------------------------ */
/* Config                                                             */
/* ------------------------------------------------------------------ */
const APP_TITLE  = 'Daily Time Report (Multi-Tenant)';
const AUTH_EMAIL = 'example.com'; // reuse simple UI login
const AUTH_PASS  = 'Ahmer184612!';

const BASE_DOMAIN = 'example.com';
const LOG_DIR   = '/home2/ogendeav/logs';
const ERR_FILE  = LOG_DIR . 'example.com/report_testtime_live.php.errors.log';
const LOCK_DIR  = '/home2/ogendeav/tmp/report_locks';
const LOCK_NAME = 'example.com';

$CENTRAL_DB = [
  'host' => 'localhost',
  'port' => 3306,
  'db'   => 'ogendeav_clients',
  'user' => 'ogendeav_clients',
  'pass' => '$q&I^WN85iYi',
];

/* ------------------------------------------------------------------ */
/* Utils / Logging                                                    */
/* ------------------------------------------------------------------ */
function ensure_dir(string $d): void { if (!is_dir($d)) @mkdir($d, 0775, true); }
ensure_dir(LOG_DIR);
ensure_dir(LOCK_DIR);
ini_set('log_errors', '1');
ini_set('error_log', ERR_FILE);

function now_ts(): string { return date('Y-m-d H:i:s'); }
function e($s){ return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); }

$GLOBALS['__EMIT'] = function(string $lvl, string $msg): void {
  echo '['.now_ts()."] ".strtoupper($lvl).": {$msg}\n";
};

set_error_handler(function ($sev,$msg,$file,$line){
  if (!(error_reporting() & $sev)) return false;
  throw new ErrorException($msg, 0, $sev, $file, $line);
});
set_exception_handler(function ($e) {
  ($GLOBALS['__EMIT'])('error', $e->getMessage());
  error_log('[EXCEPTION] '.$e->getMessage()."\n".$e->getTraceAsString());
  exit(1);
});
register_shutdown_function(function(){
  $e = error_get_last();
  if ($e && in_array($e['type'], [E_ERROR,E_PARSE,E_CORE_ERROR,E_COMPILE_ERROR], true)) {
    ($GLOBALS['__EMIT'])('fatal', "{$e['message']} at {$e['file']}:{$e['line']}");
    error_log('[FATAL] '.$e['message'].' at '.$e['file'].':'.$e['line']);
  }
});

/* ------------------------------------------------------------------ */
/* Helpers                                                            */
/* ------------------------------------------------------------------ */
function norm_key(string $s): string {
  $s = strtolower($s);
  return preg_replace('/[^a-z0-9]+/', '', $s) ?? '';
}

/* ------------------------------------------------------------------ */
/* DB + Tenants                                                       */
/* ------------------------------------------------------------------ */
function db_connect(array $cfg): mysqli {
  $m = @new mysqli($cfg['host'], $cfg['user'], $cfg['pass'], $cfg['db'], $cfg['port']);
  if ($m->connect_errno) throw new RuntimeException("Central DB connect error: {$m->connect_error}");
  $m->set_charset('utf8mb4');
  return $m;
}

/**
 * Return [['subdomain'=>'src','name'=>'SRC Oil'], ...] for Active tenants.
 * - Ignores NotifyEmails entirely.
 * - If $only is given, match (normalized) against subdomain OR name.
 */
function tenants_active(mysqli $db, ?array $only=null): array {
  $out = [];
  $sql = "SELECT TRIM(subdomain) AS subdomain, TRIM(name) AS name
          FROM clients
          WHERE Active='Y'
          ORDER BY TRIM(subdomain), TRIM(name)";
  $res = $db->query($sql);
  if (!$res instanceof mysqli_result) throw new RuntimeException('tenant query failed: '.$db->error);

  $onlySet = null;
  if ($only) {
    $onlySet = [];
    foreach ($only as $s) {
      $k = norm_key((string)$s);
      if ($k !== '') $onlySet[$k] = true;
    }
  }

  while ($r = $res->fetch_assoc()) {
    $sdRaw = (string)($r['subdomain'] ?? '');
    $nmRaw = (string)($r['name'] ?? '');
    $sd = strtolower(trim($sdRaw));
    $nm = trim($nmRaw);
    if ($sd==='') continue;

    if ($onlySet !== null) {
      $kSub = norm_key($sdRaw);
      $kNam = norm_key($nmRaw);
      if (!isset($onlySet[$kSub]) && !isset($onlySet[$kNam])) continue;
    }

    $out[] = ['subdomain'=>$sd,'name'=>$nm];
  }
  $res->free();
  return $out;
}

/* ------------------------------------------------------------------ */
/* HTTP                                                               */
/* ------------------------------------------------------------------ */
function ca_bundle_path(): ?string {
  static $c=null; if ($c!==null) return $c;
  foreach ([
    'example.com/etc/pki/tls/certs/ca-bundle.crt',
    'example.com/etc/ssl/certs/ca-bundle.crt',
    'example.com/etc/ssl/cert.pem',
    'example.com/usr/local/share/certs/ca-root-nss.crt',
    'example.com/etc/ssl/certs/ca-certificates.crt',
  ] as $f) { if (@is_readable($f)) { $c=$f; return $c; } }
  return null;
}

function http_get_json(string $url, int $timeout=18, int $retries=2, int $retryDelayMs=400) {
  $lastErr=null; $lastCode=0; $raw=null;
  for ($i=0;$i<=$retries;$i++){
    $ch=curl_init($url);
    $opts=[
      CURLOPT_RETURNTRANSFER=>true,
      CURLOPT_FOLLOWLOCATION=>true,
      CURLOPT_CONNECTTIMEOUT=>6,
      CURLOPT_TIMEOUT=>$timeout,
      CURLOPT_USERAGENT=>'ogPumper-TimeMailer/1.0 (CLI; '.PHP_OS.')',
      CURLOPT_SSL_VERIFYPEER=>true,
      CURLOPT_SSL_VERIFYHOST=>2,
      CURLOPT_IPRESOLVE=>CURL_IPRESOLVE_V4,
    ];
    $ca=ca_bundle_path(); if ($ca) $opts[CURLOPT_CAINFO]=$ca;
    curl_setopt_array($ch,$opts);
    $raw=curl_exec($ch);
    $cerr=curl_error($ch);
    $errno=curl_errno($ch);
    $code=(int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);

    if ($raw!==false && $code>=200 && $code<400){
      $data=json_decode($raw,true);
      if (is_array($data)) return $data;
      $lastErr='JSON decode error: '.json_last_error_msg(); $lastCode=$code;
    } else { $lastErr=$cerr?("cURL #$errno: $cerr"):'HTTP error'; $lastCode=$code; }

    if ($i<$retries) usleep($retryDelayMs*1000);
  }
  $msg="HTTP $lastCode: $lastErr";
  if (is_string($raw) && $raw!==''){ $msg.=" [body: ".substr(preg_replace('/\s+/', ' ',$raw),0,200)."]"; }
  throw new RuntimeException($msg);
}

/* ------------------------------------------------------------------ */
/* Render                                                             */
/* ------------------------------------------------------------------ */
function fmtn($v,$dec=2){ if($v===''||$v===null)return ''; $n=(float)$v; return $dec===0?($n==0?'':number_format($n,0)):($n==0.0?'':number_format($n,$dec)); }
function td_right($v,$dec=2){ $txt=($v===''||$v===null)?'&nbsp;':e(fmtn($v,$dec)); return '<td style="padding:8px 10px;text-align:right;vertical-align:top;border-top:1px solid #e8edf5">'.$txt.'</td>'; }
function td_text($v){ $txt=trim((string)$v)===''?'&nbsp;':e($v); return '<td style="padding:8px 10px;text-align:left;vertical-align:top;border-top:1px solid #e8edf5">'.$txt.'</td>'; }

/**
 * Build grouped matrix:
 *  - Group by UserID
 *  - List rows (Day, Date, Start, End, Hours, Mileage, Vacation, Sick)
 *  - Totals per user and grand totals
 * @param array $rows endpoint rows [{UserID,Date,Day,TimeStart,TimeEnd,Hours,Mileage,Vacation,Sick}]
 * @return array{0:string,1:int} [html, userCount]
 */
function render_timesheet_matrix(array $rows): array {
  if (empty($rows)) {
    $html = '<div style="padding:12px;font:14px system-ui,Segoe UI,Roboto,Arial;color:#0b1220">No time records for the selected window.</div>';
    return [$html, 0];
  }
  // Group by UserID
  $by = [];
  foreach ($rows as $r) {
    $uid = (string)($r['UserID'] ?? 'UNK');
    if (!isset($by[$uid])) $by[$uid] = [];
    $by[$uid][] = $r;
  }
  ksort($by, SORT_NATURAL);

  $grand = ['Hours'=>0.0,'Mileage'=>0.0,'Vacation'=>0.0,'Sick'=>0.0];

  $thead =
    '<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;width:100%;font:13px system-ui,Segoe UI,Roboto,Arial;color:#0b1220">'.
    '<thead>'.
      '<tr>'.
        '<th style="text-align:left;padding:10px 12px;background:#eff4fb;border-bottom:1px solid #e1e7f0">Pumper</th>'.
        '<th style="text-align:left;padding:10px 12px;background:#eff4fb;border-bottom:1px solid #e1e7f0">Day</th>'.
        '<th style="text-align:left;padding:10px 12px;background:#eff4fb;border-bottom:1px solid #e1e7f0">Date</th>'.
        '<th style="text-align:left;padding:10px 12px;background:#eff4fb;border-bottom:1px solid #e1e7f0">Start</th>'.
        '<th style="text-align:left;padding:10px 12px;background:#eff4fb;border-bottom:1px solid #e1e7f0">End</th>'.
        '<th style="text-align:right;padding:10px 12px;background:#eff4fb;border-bottom:1px solid #e1e7f0">Hours</th>'.
        '<th style="text-align:right;padding:10px 12px;background:#eff4fb;border-bottom:1px solid #e1e7f0">Mileage</th>'.
        '<th style="text-align:right;padding:10px 12px;background:#eff4fb;border-bottom:1px solid #e1e7f0">Vacation Hrs</th>'.
        '<th style="text-align:right;padding:10px 12px;background:#eff4fb;border-bottom:1px solid #e1e7f0">Sick Hrs</th>'.
      '</tr>'.
    '</thead><tbody>';

  $body = '';
  $rowi = 0;

  foreach ($by as $uid => $list) {
    // per-user totals
    $uTot = ['Hours'=>0.0,'Mileage'=>0.0,'Vacation'=>0.0,'Sick'=>0.0];
    foreach ($list as $r) {
      $uTot['Hours']    += (float)($r['Hours'] ?? 0);
      $uTot['Mileage']  += (float)($r['Mileage'] ?? 0);
      $uTot['Vacation'] += (float)($r['Vacation'] ?? 0);
      $uTot['Sick']     += (float)($r['Sick'] ?? 0);
    }
    $grand['Hours']    += $uTot['Hours'];
    $grand['Mileage']  += $uTot['Mileage'];
    $grand['Vacation'] += $uTot['Vacation'];
    $grand['Sick']     += $uTot['Sick'];

    // rows
    foreach ($list as $r) {
      $rowi++;
      $bg = ($rowi % 2 === 0) ? '#ffffff' : '#fcfdff';
      $body .= '<tr style="background:'.$bg.'">';
      $body .= td_text($uid);
      $body .= td_text((string)$r['Day']);
      $body .= td_text(date('m/d/Y', strtotime((string)$r['Date'])));
      $body .= td_text($r['TimeStart'] ? date('h:i A', strtotime((string)$r['TimeStart'])) : '');
      $body .= td_text($r['TimeEnd']   ? date('h:i A', strtotime((string)$r['TimeEnd']))   : '');
      $body .= td_right($r['Hours']);
      $body .= td_right($r['Mileage'], 0);
      $body .= td_right($r['Vacation'], 2);
      $body .= td_right($r['Sick'], 2);
      $body .= '</tr>';
    }

    // per-user subtotal
    $body .=
      '<tr>'.
        '<td colspan="5" style="padding:10px 12px;font-weight:700;background:#f1f5fb;border-top:2px solid #dfe7f2;text-align:right">Subtotal ('.e($uid).')</td>'.
        td_right($uTot['Hours']).
        td_right($uTot['Mileage'], 0).
        td_right($uTot['Vacation']).
        td_right($uTot['Sick']).
      '</tr>';
  }

  // grand total
  $body .=
    '<tr>'.
      '<td colspan="5" style="padding:10px 12px;font-weight:700;background:#e8eef9;border-top:2px solid #d0dcee;text-align:right">Grand Total</td>'.
      td_right($grand['Hours']).
      td_right($grand['Mileage'], 0).
      td_right($grand['Vacation']).
      td_right($grand['Sick']).
    '</tr>';

  $html = $thead.$body.'</tbody></table>';
  return [$html, count($by)];
}

function email_shell(string $title, string $subhead, string $innerHtml): string {
  return '<!doctype html><meta charset="utf-8">'.
  '<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="background:#f5f7fb;padding:24px 0">'.
    '<tr><td align="center">'.
      '<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="760" style="width:760px;max-width:96%;background:#ffffff;border:1px solid #e1e7f0;border-radius:12px">'.
        '<tr><td style="padding:20px 22px 10px 22px">'.
          '<div style="font:700 18px system-ui,Segoe UI,Roboto,Arial;color:#0b1220;line-height:1.25">'.e($title).'</div>'.
          ($subhead!=='' ? '<div style="margin-top:6px;font:14px/1.45 system-ui,Segoe UI,Roboto,Arial;color:#54657e">'.e($subhead).'</div>' : '').
        '</td></tr>'.
        '<tr><td style="padding:0 12px 16px 12px">'.$innerHtml.'</td></tr>'.
        '<tr><td style="padding:6px 22px 18px 22px">'.
          '<div style="font:12px/1.5 system-ui,Segoe UI,Roboto,Arial;color:#7b8aa3">Auto-generated by ogPumper.</div>'.
        '</td></tr>'.
      '</table>'.
    '</td></tr>'.
  '</table>';
}

function send_mail_native(array $to, string $subject, string $html): bool {
  if (empty($to)) return false;
  $hdr = [
    'MIME-Version: 1.0',
    'Content-Type: text/html; charset=UTF-8',
    'From: ogPumper Reports <dev@example.com>',
    'Reply-To: dev@example.com',
    'X-Report-App: report_testtime_live.php',
    'X-Report-TS: ' . now_ts(),
  ];
  $toList = implode(',', $to);
  $encodedSubj = '=?UTF-8?B?'.base64_encode($subject).'?=';
  return @mail($toList, $encodedSubj, $html, implode("\r\n", $hdr), '-f dev@example.com');
}

/* ---------------- Lock helpers ---------------- */
/** @return resource|null */
function acquire_lock() {
  $fp = fopen(LOCK_DIR.'/'.LOCK_NAME, 'c+');
  if (!$fp) return null;
  if (!flock($fp, LOCK_EX | LOCK_NB)) { fclose($fp); return null; }
  ftruncate($fp, 0); fwrite($fp, (string)getmypid()); fflush($fp);
  return $fp;
}
/** @param resource|null $fp */
function release_lock($fp): void { if ($fp) { flock($fp, LOCK_UN); fclose($fp); } }

/* ------------------------------------------------------------------ */
/* Runner                                                             */
/* ------------------------------------------------------------------ */
function parse_to_arg(?string $raw): array {
  if (!$raw) return [];
  $emails=[];
  if (preg_match_all('/[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,63}/i',$raw,$m) && !empty($m[0])) {
    foreach ($m[0] as $addr) { $addr=strtolower($addr); if (!in_array($addr,$emails,true)) $emails[]=$addr; }
  }
  return $emails;
}

function do_run(callable $emit, bool $dryRun=false, ?array $only=null, ?array $overrideTo=null): void {
  global $CENTRAL_DB;

  $today = (new DateTimeImmutable('today'))->format('Y-m-d');
  $yday  = (new DateTimeImmutable('yesterday'))->format('Y-m-d');

  // central lookup
  try { $db = db_connect($CENTRAL_DB); }
  catch (Throwable $e) { $emit('error', "Central DB error: ".$e->getMessage()); return; }

  $tenants = [];
  try { $tenants = tenants_active($db, $only); }
  catch (Throwable $e) { $emit('error', "Tenant lookup failed: ".$e->getMessage()); }
  finally { $db->close(); }

  if (empty($tenants)) {
    if ($only) {
      $emit('error', 'No tenants matched --only=' . implode(',', $only) . ' (check clients.subdomain/name & Active=Y).');
      exit(1);
    }
    $emit('log', 'No active tenants found. Nothing to do.');
    $emit('done', 'SKIPPED');
    return;
  }

  foreach ($tenants as $t) {
    $sd  = strtolower(trim((string)$t['subdomain']));
    $nm  = trim((string)$t['name']);
    $tos = $overrideTo ?? []; // NotifyEmails ignored; use --to

    // host safety
    if (!preg_match('/^[a-z0-9-]+$/', $sd)) {
      $emit('error', "Invalid subdomain for tenant: {$sd}");
      continue;
    }

    $emit('log', "Tenant: {$sd}".($nm!=='' ? " ({$nm})" : ''));
    $emit('log', "Recipients (--to): ".(!empty($tos) ? implode(',', $tos) : '[none provided]'));

    $qs = http_build_query([
      'From'=>$yday,
      'Thru'=>$today,
      'Pumper'=>'All',
      '_nocache'=>time()
    ]);
    $url = "example.com//example.com".BASE_DOMAIN."example.com/service_testtime.php?{$qs}";

    $emit('stage', 'fetch');
    $emit('log', "Fetch URL → {$url}");

    $rows = [];
    try {
      $rows = http_get_json($url, 18, 2, 500);
      $count = is_array($rows) ? count($rows) : 0;
      $emit('log', "Fetched {$count} time rows (2-day window).");
    } catch (Throwable $e) {
      $emit('error', "Fetch failed: ".$e->getMessage());
      continue;
    }

    $emit('stage', 'render');
    [$tableHtml, $userCount] = render_timesheet_matrix(is_array($rows)?$rows:[]);
    $emit('log', "Rendered for {$userCount} pumper(s).");

    if ($dryRun) {
      $emit('log', "Dry-run: skipping email send for {$sd}.");
      continue;
    }

    if (!empty($tos)) {
      $emit('stage', 'email_send');
      $subTenant = $nm !== '' ? $nm : $sd;
      $subject = "Daily Time ({$subTenant}) — {$today} vs {$yday} — {$userCount} pumpers";
      $html    = email_shell("Daily time report for {$today} vs {$yday} ({$subTenant})", implode(', ',$tos), $tableHtml);
      $sent    = send_mail_native($tos, $subject, $html);
      $emit('log', $sent ? 'Email sent.' : 'Email send FAILED (mail()).');
    } else {
      $emit('log', "No --to recipients — skipping email for {$sd}.");
    }
  }

  $emit('done', 'OK');
}

/* ------------------------------------------------------------------ */
/* CLI                                                                */
/* ------------------------------------------------------------------ */
if (PHP_SAPI === 'cli') {
  $opts = getopt('', ['run::','dry-run::','only::','sub::','to::']);
  $run     = array_key_exists('run', $opts);
  $dryRun  = array_key_exists('dry-run', $opts);

  $onlyArg = '';
  if (!empty($opts['only'])) $onlyArg = (string)$opts['only'];
  elseif (!empty($opts['sub'])) $onlyArg = (string)$opts['sub'];

  $only = null;
  if ($onlyArg !== '' && strtolower(trim($onlyArg)) !== 'all') {
    $only = array_values(array_filter(array_map('trim', preg_split('/[,\s;]+/', $onlyArg))));
  }

  $overrideTo = null;
  if (!empty($opts['to'])) {
    $overrideTo = parse_to_arg((string)$opts['to']);
  }

  if ($run) {
    $lock = acquire_lock();
    if (!$lock) { ($GLOBALS['__EMIT'])('log', 'SKIP: Another instance is running.'); exit(0); }
    $emit = $GLOBALS['__EMIT'];
    try {
      $emit('log', 'Initializing…');
      if ($only) $emit('log', 'Limit to: '.implode(',', $only));
      else       $emit('log', 'Processing: ALL active tenants');
      if ($overrideTo) $emit('log', 'Override recipients via --to (' . implode(',', $overrideTo) . ')');
      do_run($emit, $dryRun, $only, $overrideTo);
    } finally { release_lock($lock); }
    exit(0);
  }

  echo "Usage: php ".basename(__FILE__)." --run [--dry-run] [--only=sub1,sub2] [--to=\"a@b,c@d\"]\n";
  echo "       (legacy)                       [--sub=sub1,sub2]\n";
  exit(0);
}

/* ------------------------------------------------------------------ */
/* Minimal Web UI                                                     */
/* ------------------------------------------------------------------ */
function is_logged_in(): bool { return !empty($_SESSION['auth_ok']); }
function require_login_or_redirect(): void { if (!is_logged_in()) { header('Location: ?login=1'); exit; } }
function csrf_token(): string { if (empty($_SESSION['csrf'])) $_SESSION['csrf']=bin2hex(random_bytes(16)); return $_SESSION['csrf']; }

if (isset($_POST['do_login'])) {
  $email = trim($_POST['email'] ?? '');
  $pass  = $_POST['password'] ?? '';
  $ok = ($email === AUTH_EMAIL && $pass === AUTH_PASS);
  if ($ok) { $_SESSION['auth_ok'] = true; header('Location: ./'.basename(__FILE__)); exit; }
  $_SESSION['auth_err'] = 'Invalid credentials'; header('Location: ?login=1'); exit;
}
if (isset($_GET['logout'])) { session_destroy(); header('Location: ./'.basename(__FILE__)); exit; }

if (isset($_GET['action']) && $_GET['action']==='run') {
  require_login_or_redirect();
  if (!isset($_GET['csrf']) || $_GET['csrf'] !== ($_SESSION['csrf'] ?? '')) {
    http_response_code(403); header('Content-Type: text/plain'); echo "CSRF failed"; exit;
  }
  @ini_set('example.com', '0');
  @ini_set('output_buffering', 'off');
  @ini_set('implicit_flush', '1');
  while (ob_get_level() > 0) { @ob_end_flush(); }
  @ob_implicit_flush(1);
  header('Content-Type: text/plain; charset=utf-8');
  echo "--- start ---\n";

  $only = null;
  if (!empty($_GET['only'])) {
    $arg = trim((string)$_GET['only']);
    if (strtolower($arg) !== 'all') {
      $only = array_values(array_filter(array_map('trim', preg_split('/[,\s;]+/', $arg))));
    }
  }

  $emit = function(string $event, string $data) {
    echo "[".date('H:i:s')."] ".strtoupper($event).": {$data}\n";
    @flush();
  };
  try {
    $emit('log', 'Initializing…');
    if ($only) $emit('log', 'Limit to: '.implode(',', $only));
    else       $emit('log', 'Processing: ALL active tenants');
    // Web UI has no --to override; recipients must be provided via CLI if desired.
    do_run($emit, false, $only, null);
  } catch (Throwable $e) {
    $emit('error', $e->getMessage());
  }
  echo "--- end ---\n";
  exit;
}

$today = (new DateTimeImmutable('today'))->format('Y-m-d');
if (isset($_GET['login']) || !is_logged_in()) {
  $err = $_SESSION['auth_err'] ?? ''; unset($_SESSION['auth_err']);
  ?>
  <!doctype html>
  <meta charset="utf-8">
  <title><?=e(APP_TITLE)?> — Login</title>
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <div style="min-height:100vh;display:grid;place-items:center;background:#0b1220;color:#d7e1ff;font:15px system-ui,Segoe UI,Roboto,Arial;padding:24px">
    <form method="post" style="background:#121a2b;border:1px solid #1c2740;border-radius:16px;max-width:420px;width:100%;padding:22px">
      <h1 style="margin:0 0 14px;font-size:18px"><?=e(APP_TITLE)?> — Login</h1>
      <?php if ($err): ?><div style="color:#ff7a7a;margin:8px 0"><?=e($err)?></div><?php endif; ?>
      <label>Email</label>
      <input name="email" type="email" required value="<?=e(AUTH_EMAIL)?>" style="width:100%;padding:10px;border-radius:10px;border:1px solid #273454;background:#0f1524;color:#d7e1ff">
      <label>Password</label>
      <input name="password" type="password" required style="width:100%;padding:10px;border-radius:10px;border:1px solid #273454;background:#0f1524;color:#d7e1ff">
      <button class="btn" name="do_login" value="1" style="margin-top:16px;width:100%;padding:12px;border-radius:12px;border:0;background:#5b8cff;color:white;font-weight:600;cursor:pointer">Sign in</button>
      <div style="margin-top:10px;color:#94a3b8;font-size:12px">Use the company credentials for this tool.</div>
    </form>
  </div>
  <?php
  exit;
}

$csrf = csrf_token();
?>
<!doctype html>
<meta charset="utf-8">
<title><?=e(APP_TITLE)?></title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<div style="max-width:900px;margin:24px auto;padding:0 16px;font:14px system-ui,Segoe UI,Roboto,Arial;color:#d7e1ff;background:#0b1220">
  <div style="display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid #1f2a44;padding:12px 0;margin-bottom:16px">
    <h1 style="margin:0;font-size:16px"><?=e(APP_TITLE)?></h1>
    <div><span style="padding:3px 8px;border-radius:999px;background:#101a33;border:1px solid #1f2a44">Today: <b><?=e($today)?></b></span>
         <a href="?logout=1" style="margin-left:8px;color:#a9c3ff">Logout</a></div>
  </div>

  <div style="background:#0f172a;border:1px solid #1f2a44;border-radius:12px;padding:12px;margin-bottom:16px">
    <label for="only">Only (comma-separated subdomains):</label>
    <input id="only" type="text" placeholder="e.g. src,verado,stasney" style="width:100%;padding:8px;border-radius:10px;border:1px solid #2a3558;background:#0b1326;color:#d7e1ff;margin:6px 0 10px">
    <button id="runBtn" style="padding:10px 14px;border-radius:12px;border:1px solid #2a3a62;background:#5b8cff;color:#fff;font-weight:600;cursor:pointer">▶ Run Now</button>
  </div>

  <div style="background:#0f172a;border:1px solid #1f2a44;border-radius:12px;padding:12px">
    <strong>Live Log</strong>
    <pre id="log" style="height:320px;overflow:auto;background:#0b1326;border:1px solid #1f2a44;border-radius:12px;padding:10px;white-space:pre-wrap;line-height:1.35;margin-top:8px"></pre>
  </div>
</div>

<script>
(function(){
  const runBtn = document.getElementById('runBtn');
  const onlyEl = document.getElementById('only');
  const logEl  = document.getElementById('log');
  function append(s){ logEl.textContent += s + "\n"; logEl.scrollTop = logEl.scrollHeight; }
  runBtn.onclick = function(){
    runBtn.disabled = true;
    logEl.textContent = '--- starting ---\n';
    const raw = (onlyEl.value||'').trim();
    const only = raw ? encodeURIComponent(raw) : '';
    const url  = '<?=basename(__FILE__)?>?action=run&csrf=<?=e($csrf)?>' + (only ? '&only='+only : '');
    fetch(url).then(r=>r.text()).then(t=>{ append(t); runBtn.disabled=false; }).catch(e=>{ append('ERROR: '+e); runBtn.disabled=false; });
  };
})();
</script>
