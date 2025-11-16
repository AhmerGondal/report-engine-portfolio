/*
 * NOTE: This file was sanitized on 2025-11-16.
 * Potentially sensitive literals (domains, emails, IPs, and secret-like assignments) were anonymized.
 * See docs/SECURITY.md for details.
 * Original filename: report_testprod_live.php
 */
require __DIR__ . '/../scripts/bootstrap_env.php';

#!/usr/bin/env php 
<?php
declare(strict_types=1);

/**
 * report_testprod_live.php  —  REGEN 2025-11-10
 * Multi-tenant daily production emailer (yesterday vs today).
 * - Robust --only= filtering (normalized) against clients.subdomain OR clients.name
 * - Ignores clients.NotifyEmails entirely; use --to= to specify recipients
 * - NEW: supports --as-user=INV123 --tags="Permian,Core" --pumpers="bryan,kevin"
 *        → passed to tenant as AsUser/AsRole=I, TagsCsv, PumpersCsv
 * - Clear failures when --only matches 0 tenants (exit 1 so scheduler marks FAIL)
 * - Strong logging to STDOUT (captured by cron) + PHP error_log
 * - IPv4 curl + auto CA bundle + JSON unwrap (data/data.data)
 * - Envelope sender (-f) for better deliverability
 * - Minimal Web UI kept
 */

ini_set('display_errors', '0');
error_reporting(E_ALL);
mysqli_report(MYSQLI_REPORT_OFF);
mb_internal_encoding('UTF-8');
set_time_limit(0);
umask(0002);

// Timezone: ALL Chicago (fallback to UTC if unavailable).
(function(){
  $tz = 'America/Chicago';
  try {
    if (!@date_default_timezone_set($tz)) { date_default_timezone_set('UTC'); }
  } catch (Throwable $e) { date_default_timezone_set('UTC'); }
})();

if (PHP_SAPI !== 'cli') { session_start(); }

/* ------------------------------------------------------------------ */
/* Configuration                                                      */
/* ------------------------------------------------------------------ */
const APP_TITLE  = 'Daily Production Report (Multi-Tenant)';
const AUTH_EMAIL = 'example.com';
const AUTH_PASS  = 'Ahmer184612!';

const BASE_DOMAIN = 'example.com';

// Prefer paths outside webroot for cron artifacts.
const LOG_DIR   = '/home2/ogendeav/logs';
const ERR_FILE  = LOG_DIR . 'example.com/report_testprod_live.php.errors.log';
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
/* Utilities / Logging                                                */
/* ------------------------------------------------------------------ */
function ensure_dir(string $dir): void { if (!is_dir($dir)) { @mkdir($dir, 0775, true); } }
ensure_dir(LOG_DIR);
ensure_dir(LOCK_DIR);
ini_set('log_errors', '1');
ini_set('error_log', ERR_FILE);

function now_ts(): string { return date('Y-m-d H:i:s'); }
function e($s){ return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); }

/** Always print to STDOUT (cron captures with >> ... 2>&1) */
$GLOBALS['__EMITTER'] = function(string $level, string $msg): void {
  $level = strtoupper($level);
  echo '[' . now_ts() . "] {$level}: {$msg}\n";
};

/** Convert PHP errors → exceptions; log fatals on shutdown. */
set_error_handler(function ($severity, $message, $file, $line) {
  if (!(error_reporting() & $severity)) return false;
  throw new ErrorException($message, 0, $severity, $file, $line);
});
set_exception_handler(function ($e) {
  ($GLOBALS['__EMITTER'])('error', $e->getMessage());
  error_log('[EXCEPTION] ' . $e->getMessage() . "\n" . $e->getTraceAsString());
  exit(1);
});
register_shutdown_function(function () {
  $e = error_get_last();
  if ($e && in_array($e['type'], [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR], true)) {
    ($GLOBALS['__EMITTER'])('fatal', "{$e['message']} at {$e['file']}:{$e['line']}");
    error_log('[FATAL] ' . $e['message'] . " at {$e['file']}:{$e['line']}");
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
/* DB                                                                 */
/* ------------------------------------------------------------------ */
function db_connect(array $cfg): mysqli {
  $m = @new mysqli($cfg['host'], $cfg['user'], $cfg['pass'], $cfg['db'], $cfg['port']);
  if ($m->connect_errno) throw new RuntimeException("Central DB connect error: {$m->connect_error}");
  $m->set_charset('utf8mb4');
  return $m;
}

/**
 * Return e.g. [['subdomain'=>'src','name'=>'SRC Oil'], ...]
 * - Include ALL Active='Y' tenants (no dependency on NotifyEmails).
 * - If $only is given, match (normalized) against subdomain OR name.
 */
function tenants_active(mysqli $db, ?array $only = null): array {
  $out = [];

  $fields = "TRIM(subdomain) AS subdomain, TRIM(name) AS name";
  $sql = "SELECT {$fields}
          FROM clients
          WHERE Active='Y'
          ORDER BY TRIM(subdomain), TRIM(name)";

  $res = $db->query($sql);
  if (!$res instanceof mysqli_result) {
    throw new RuntimeException("Tenant query failed: " . $db->error);
  }

  $onlySet = null;
  if (is_array($only) && !empty($only)) {
    $onlySet = [];
    foreach ($only as $s) {
      $k = norm_key((string)$s);
      if ($k !== '') $onlySet[$k] = true;
    }
  }

  while ($row = $res->fetch_assoc()) {
    $sdRaw = (string)($row['subdomain'] ?? '');
    $nmRaw = (string)($row['name'] ?? '');
    $sd = strtolower(trim($sdRaw));
    $nm = trim($nmRaw);

    if ($sd === '') continue;

    if ($onlySet !== null) {
      $kSub = norm_key($sdRaw);
      $kNam = norm_key($nmRaw);
      if (!isset($onlySet[$kSub]) && !isset($onlySet[$kNam])) continue;
    }

    $out[] = ['subdomain' => $sd, 'name' => $nm];
  }
  $res->free();

  return $out;
}

/* ------------------------------------------------------------------ */
/* HTTP                                                               */
/* ------------------------------------------------------------------ */
function ca_bundle_path(): ?string {
  static $cache = null;
  if ($cache !== null) return $cache;
  $candidates = [
    'example.com/etc/pki/tls/certs/ca-bundle.crt',
    'example.com/etc/ssl/certs/ca-bundle.crt',
    'example.com/etc/ssl/cert.pem',
    'example.com/usr/local/share/certs/ca-root-nss.crt',
    'example.com/etc/ssl/certs/ca-certificates.crt',
  ];
  foreach ($candidates as $f) {
    if (@is_readable($f)) { $cache = $f; return $cache; }
  }
  return null;
}

/** HTTP GET JSON with retries; IPv4; strict TLS with auto CA; short body snippet on error. */
function http_get_json(string $url, int $timeout=18, int $retries=2, int $retryDelayMs=400, array $headers=[] ) {
  $lastErr = null; $lastCode = 0; $raw = null;

  for ($i=0; $i<= $retries; $i++) {
    $ch = curl_init($url);
    $opts = [
      CURLOPT_RETURNTRANSFER => true,
      CURLOPT_FOLLOWLOCATION => true,
      CURLOPT_CONNECTTIMEOUT => 6,
      CURLOPT_TIMEOUT        => $timeout,
      CURLOPT_USERAGENT      => 'ogPumper-ProdMailer/2.3 (CLI; '.PHP_OS.')',
      CURLOPT_SSL_VERIFYPEER => true,
      CURLOPT_SSL_VERIFYHOST => 2,
      CURLOPT_IPRESOLVE      => CURL_IPRESOLVE_V4,
    ];
    $ca = ca_bundle_path();
    if ($ca) $opts[CURLOPT_CAINFO] = $ca;
    if (!empty($headers)) $opts[CURLOPT_HTTPHEADER] = $headers;

    curl_setopt_array($ch, $opts);
    $raw  = curl_exec($ch);
    $cerr = curl_error($ch);
    $errno= curl_errno($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);

    if ($raw !== false && $code >= 200 && $code < 400) {
      $data = json_decode($raw, true);
      if (is_array($data)) {
        if (isset($data['data']) && is_array($data['data'])) return $data['data'];
        return $data;
      }
      $lastErr = 'JSON decode error: '.json_last_error_msg();
      $lastCode = $code;
    } else {
      $lastErr = $cerr ? "cURL #$errno: $cerr" : 'HTTP error';
      $lastCode = $code;
    }

    if ($i < $retries) usleep($retryDelayMs * 1000);
  }

  $msg = "HTTP $lastCode: $lastErr";
  if (is_string($raw) && strlen($raw)>0) {
    $snippet = substr(preg_replace('/\s+/', ' ', $raw), 0, 200);
    $msg .= " [body: {$snippet}]";
  }
  throw new RuntimeException($msg);
}

/* ------------------------------------------------------------------ */
/* Matrix / Render                                                    */
/* ------------------------------------------------------------------ */
function fmtn($v, $dec=2){
  if ($v === '' || $v === null) return '';
  $n = (float)$v;
  if ($dec === 0) return ($n==0 ? '' : number_format($n, 0));
  return ($n==0.0 ? '' : number_format($n, $dec));
}
function td_right($v, $dec=2){
  $txt = ($v === '' || $v === null) ? '&nbsp;' : e(fmtn($v, $dec));
  return '<td style="padding:8px 10px;text-align:right;vertical-align:top;border-top:1px solid #e8edf5">'.$txt.'</td>';
}
function td_text($v){
  $txt = trim((string)$v) === '' ? '&nbsp;' : e($v);
  return '<td style="padding:8px 10px;text-align:left;vertical-align:top;border-top:1px solid #e8edf5">'.$txt.'</td>';
}

/** Build a 2-day per-lease matrix from EM rows. */
function build_matrix(array $rows, string $d1, string $d2): array {
  $norm = [];
  foreach ($rows as $r) {
    $date = substr((string)($r['GaugeDate'] ?? ''), 0, 10);
    if ($date !== $d1 && $date !== $d2) continue;

    $lease   = (string)($r['LeaseID'] ?? $r['LeaseId'] ?? '');
    $loc     = (string)($r['Location'] ?? $r['LeaseName'] ?? '');
    $pumper  = (string)($r['PumperID'] ?? $r['PumperId'] ?? '');
    $comment = (string)($r['Comment'] ?? '');
    $onhand  = (float)($r['AsOfOH'] ?? $r['OnHand'] ?? $r['LastOH'] ?? 0);
    $images  = (string)($r['Images'] ?? '');
    $key     = $lease ?: $loc ?: 'UNK';

    if (!isset($norm[$key])) {
      $norm[$key] = [
        'LeaseID' => $lease,
        'Location'=> $loc,
        'PumperID'=> $pumper,
        'Comment' => $comment,
        'BblsOH'  => $onhand,
        'RunBbls' => 0.0,
        'WaterHauled'=>0.0,
        'BSWDraw'=>0.0,
        'Images' => $images,
        'd1'=>['Oil'=>0.0,'Gas'=>0.0,'Water'=>0.0,'Injected'=>0.0],
        'd2'=>['Oil'=>0.0,'Gas'=>0.0,'Water'=>0.0,'Injected'=>0.0],
      ];
    }

    $norm[$key]['RunBbls']      += (float)($r['RunBbls'] ?? 0);
    $norm[$key]['WaterHauled']  += (float)($r['WaterHauledBbls'] ?? 0);
    $norm[$key]['BSWDraw']      += (float)($r['DrawBbls'] ?? 0);

    $slot = ($date === $d2) ? 'd2' : 'd1';
    $norm[$key][$slot]['Oil']      += (float)($r['Produced'] ?? 0);
    $norm[$key][$slot]['Gas']      += (float)($r['Gas'] ?? 0);
    $norm[$key][$slot]['Water']    += (float)($r['WaterTotal'] ?? $r['ProducedWaterTotal'] ?? 0);
    $norm[$key][$slot]['Injected'] += (float)($r['InjectedWaterTotal'] ?? 0);

    if ($norm[$key]['Location']==='' && $loc!=='') $norm[$key]['Location'] = $loc;
    if ($norm[$key]['PumperID']==='' && $pumper!=='') $norm[$key]['PumperID'] = $pumper;
    if ($comment && !$norm[$key]['Comment']) $norm[$key]['Comment'] = $comment;
    if ($onhand>0 && $norm[$key]['BblsOH']==0) $norm[$key]['BblsOH'] = $onhand;
    if ($images && !$norm[$key]['Images']) $norm[$key]['Images'] = $images;
  }

  uasort($norm, function($a,$b){
    $al = strtoupper($a['Location']); $bl = strtoupper($b['Location']);
    if ($al === $bl) return strcmp($a['LeaseID'],$b['LeaseID']);
    return strcmp($al,$bl);
  });

  return array_values($norm);
}

function render_2day_matrix(array $rows, string $d1, string $d2): array {
  $matrix = build_matrix($rows, $d1, $d2);
  if (empty($matrix)) {
    $html = '<div style="padding:12px;font:14px system-ui,Segoe UI,Roboto,Arial;color:#0b1220">No production data for <b>'.e($d1).'</b> / <b>'.e($d2).'</b>.</div>';
    return [$html, 0];
  }

  $tot = [
    'd1'=>['Oil'=>0,'Gas'=>0,'Water'=>0,'Injected'=>0],
    'd2'=>['Oil'=>0,'Gas'=>0,'Water'=>0,'Injected'=>0],
    'BblsOH'=>0,'RunBbls'=>0,'WaterHauled'=>0,'BSWDraw'=>0,
  ];
  foreach ($matrix as $m) {
    foreach (['Oil','Gas','Water','Injected'] as $k) {
      $tot['d1'][$k] += $m['d1'][$k];
      $tot['d2'][$k] += $m['d2'][$k];
    }
    $tot['RunBbls']     += $m['RunBbls'];
    $tot['WaterHauled'] += $m['WaterHauled'];
    $tot['BSWDraw']     += $m['BSWDraw'];
    $tot['BblsOH']      += $m['BblsOH'];
  }

  $thead =
  '<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;width:100%;font:13px system-ui,Segoe UI,Roboto,Arial;color:#0b1220">'.
    '<thead>'.
      '<tr>'.
        '<th style="text-align:left;padding:10px 12px;background:#eff4fb;border-bottom:1px solid #e1e7f0">Location</th>'.
        '<th colspan="4" style="text-align:center;padding:10px 12px;background:#eff4fb;border-bottom:1px solid #e1e7f0">'.e(date('m/d', strtotime($d1))).'</th>'.
        '<th colspan="4" style="text-align:center;padding:10px 12px;background:#eff4fb;border-bottom:1px solid #e1e7f0">'.e(date('m/d', strtotime($d2))).'</th>'.
        '<th style="text-align:left;padding:10px 12px;background:#eff4fb;border-bottom:1px solid #e1e7f0">Comment</th>'.
        '<th style="text-align:right;padding:10px 12px;background:#eff4fb;border-bottom:1px solid #e1e7f0">Bbls OH</th>'.
        '<th style="text-align:right;padding:10px 12px;background:#eff4fb;border-bottom:1px solid #e1e7f0">Run Bbls</th>'.
        '<th style="text-align:right;padding:10px 12px;background:#eff4fb;border-bottom:1px solid #e1e7f0">Water Hauled</th>'.
        '<th style="text-align:right;padding:10px 12px;background:#eff4fb;border-bottom:1px solid #e1e7f0">BS&amp;W Draw</th>'.
        '<th style="text-align:left;padding:10px 12px;background:#eff4fb;border-bottom:1px solid #e1e7f0">Images</th>'.
        '<th style="text-align:left;padding:10px 12px;background:#eff4fb;border-bottom:1px solid #e1e7f0">Lease&nbsp;ID</th>'.
        '<th style="text-align:left;padding:10px 12px;background:#eff4fb;border-bottom:1px solid #e1e7f0">Pumper&nbsp;ID</th>'.
      '</tr>'.
      '<tr>'.
        '<th style="text-align:left;padding:8px 12px;background:#f7faff;border-bottom:1px solid #e9eef5"></th>'.
        '<th style="text-align:right;padding:8px 10px;background:#f7faff;border-bottom:1px solid #e9eef5">Oil</th>'.
        '<th style="text-align:right;padding:8px 10px;background:#f7faff;border-bottom:1px solid #e9eef5">Gas</th>'.
        '<th style="text-align:right;padding:8px 10px;background:#f7faff;border-bottom:1px solid #e9eef5">Water</th>'.
        '<th style="text-align:right;padding:8px 10px;background:#f7faff;border-bottom:1px solid #e9eef5">Injected</th>'.
        '<th style="text-align:right;padding:8px 10px;background:#f7faff;border-bottom:1px solid #e9eef5">Oil</th>'.
        '<th style="text-align:right;padding:8px 10px;background:#f7faff;border-bottom:1px solid #e9eef5">Gas</th>'.
        '<th style="text-align:right;padding:8px 10px;background:#f7faff;border-bottom:1px solid #e9eef5">Water</th>'.
        '<th style="text-align:right;padding:8px 10px;background:#f7faff;border-bottom:1px solid #e9eef5">Injected</th>'.
        '<th style="text-align:left;padding:8px 12px;background:#f7faff;border-bottom:1px solid #e9eef5"></th>'.
        '<th style="text-align:right;padding:8px 10px;background:#f7faff;border-bottom:1px solid #e9eef5"></th>'.
        '<th style="text-align:right;padding:8px 10px;background:#f7faff;border-bottom:1px solid #e9eef5"></th>'.
        '<th style="text-align:right;padding:8px 10px;background:#f7faff;border-bottom:1px solid #e9eef5"></th>'.
        '<th style="text-align:left;padding:8px 12px;background:#f7faff;border-bottom:1px solid #e9eef5"></th>'.
        '<th style="text-align:left;padding:8px 12px;background:#f7faff;border-bottom:1px solid #e9eef5"></th>'.
        '<th style="text-align:left;padding:8px 12px;background:#f7faff;border-bottom:1px solid #e9eef5"></th>'.
      '</tr>'.
    '</thead><tbody>';

  $rowsHtml = '';
  $i = 0;
  foreach ($matrix as $m) {
    $i++;
    $bg = ($i % 2 === 0) ? '#ffffff' : '#fcfdff';
    $rowsHtml .= '<tr style="background:'.$bg.'">';
    $rowsHtml .= '<td style="padding:8px 12px;text-align:left;vertical-align:top;border-top:1px solid #e8edf5">'.e($m['Location']).'</td>';
    // d1
    $rowsHtml .= td_right($m['d1']['Oil']);
    $rowsHtml .= td_right($m['d1']['Gas'], 0);
    $rowsHtml .= td_right($m['d1']['Water']);
    $rowsHtml .= td_right($m['d1']['Injected']);
    // d2
    $rowsHtml .= td_right($m['d2']['Oil']);
    $rowsHtml .= td_right($m['d2']['Gas'], 0);
    $rowsHtml .= td_right($m['d2']['Water']);
    $rowsHtml .= td_right($m['d2']['Injected']);
    // misc
    $rowsHtml .= td_text($m['Comment']);
    $rowsHtml .= td_right($m['BblsOH']);
    $rowsHtml .= td_right($m['RunBbls']);
    $rowsHtml .= td_right($m['WaterHauled']);
    $rowsHtml .= td_right($m['BSWDraw']);
    // images cell
    $imgCell = trim((string)$m['Images']);
    if ($imgCell !== '' && filter_var($imgCell, FILTER_VALIDATE_URL)) {
      $imgCell = '<a href="'.e($m['Images']).'" target="_blank" style="color:#2251d1;text-decoration:none">view</a>';
    } elseif ($imgCell === '') {
      $imgCell = '&nbsp;';
    } else {
      $imgCell = e($imgCell);
    }
    $rowsHtml .= '<td style="padding:8px 10px;text-align:left;vertical-align:top;border-top:1px solid #e8edf5">'.$imgCell.'</td>';
    $rowsHtml .= td_text($m['LeaseID']);
    $rowsHtml .= td_text($m['PumperID']);
    $rowsHtml .= '</tr>';
  }

  $rowsHtml .=
    '<tr>'.
      '<td style="padding:10px 12px;font-weight:700;background:#f1f5fb;border-top:2px solid #dfe7f2">Totals</td>'.
      td_right($tot['d1']['Oil']).
      td_right($tot['d1']['Gas'], 0).
      td_right($tot['d1']['Water']).
      td_right($tot['d1']['Injected']).
      td_right($tot['d2']['Oil']).
      td_right($tot['d2']['Gas'], 0).
      td_right($tot['d2']['Water']).
      td_right($tot['d2']['Injected']).
      '<td style="padding:10px 12px;background:#f1f5fb;border-top:2px solid #dfe7f2">&nbsp;</td>'.
      td_right($tot['BblsOH']).
      td_right($tot['RunBbls']).
      td_right($tot['WaterHauled']).
      td_right($tot['BSWDraw']).
      '<td style="padding:10px 12px;background:#f1f5fb;border-top:2px solid #dfe7f2">&nbsp;</td>'.
      '<td style="padding:10px 12px;background:#f1f5fb;border-top:2px solid #dfe7f2">&nbsp;</td>'.
      '<td style="padding:10px 12px;background:#f1f5fb;border-top:2px solid #dfe7f2">&nbsp;</td>'.
    '</tr>'.
  '</tbody></table>';

  return [$thead.$rowsHtml, count($matrix)];
}

function email_shell(string $title, string $subhead, string $innerHtml): string {
  return '<!doctype html>'.
         '<html><head><meta charset="utf-8"></head><body>'.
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
         '</table>'.
         '</body></html>';
}

/** Native mail() w/ envelope sender for better deliverability. */
function send_mail_native(array $to, string $subject, string $html): bool {
  if (empty($to)) return false;
  $hdr = [
    'MIME-Version: 1.0',
    'Content-Type: text/html; charset=UTF-8',
    'Content-Transfer-Encoding: quoted-printable',
    'From: ogPumper Reports <dev@example.com>',
    'Reply-To: dev@example.com',
    'X-Report-App: report_testprod_live.php',
    'X-Report-TS: ' . now_ts(),
  ];
  $toList = implode(',', $to);
  $encodedSubj = '=?UTF-8?B?'.base64_encode($subject).'?=';
  return @mail($toList, $encodedSubj, quoted_printable_encode($html), implode("\r\n", $hdr), '-f dev@example.com');
}

/* ---------------- Lock helpers (no invalid type hints) ------------ */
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

function do_run(
  callable $emit,
  bool $dryRun=false,
  ?array $only=null,
  ?array $overrideTo=null,
  ?string $asUser=null,
  ?string $tagsCsv=null,
  ?string $pumpersCsv=null
): void {
  global $CENTRAL_DB;

  $today = (new DateTimeImmutable('today'))->format('Y-m-d');
  $yday  = (new DateTimeImmutable('yesterday'))->format('Y-m-d');

  // central lookup
  try {
    $db = db_connect($CENTRAL_DB);
  } catch (Throwable $e) {
    $emit('error', "Central DB error: ".$e->getMessage());
    return;
  }

  $tenants = [];
  try {
    $tenants = tenants_active($db, $only);
  } catch (Throwable $e) {
    $emit('error', "Tenant lookup failed: ".$e->getMessage());
  } finally {
    $db->close();
  }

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
    $sd   = strtolower(trim((string)$t['subdomain']));
    $name = trim((string)$t['name']);
    $tos  = $overrideTo ?? []; // NotifyEmails ignored by design

    // hostname safety
    if (!preg_match('/^[a-z0-9-]+$/', $sd)) {
      $emit('error', "Invalid subdomain for tenant: {$sd}");
      continue;
    }

    $emit('log', "Tenant: {$sd}".($name!=='' ? " ({$name})" : ''));
    $emit('log', "Recipients (--to): ".(!empty($tos) ? implode(',', $tos) : '[none provided]'));

    $filtersLog = [];
    if ($asUser)     $filtersLog[] = "as-user=".$asUser;
    if ($tagsCsv)    $filtersLog[] = "tags=".$tagsCsv;
    if ($pumpersCsv) $filtersLog[] = "pumpers=".$pumpersCsv;
    if ($filtersLog) $emit('log', "Filters: ".implode(' ', $filtersLog));

    $qsArr = [
      'Rpt'=>'EM',
      'QD'=>30,
      'LeaseID'=>'~ALL~',
      'From'=>$yday,
      'Thru'=>$today,
      'Tag'=>'All',
      '_nocache'=>time()
    ];
    if ($asUser) {
      $qsArr['AsUser'] = $asUser;
      $qsArr['AsRole'] = 'I';
    }
    if ($tagsCsv)    $qsArr['TagsCsv']    = $tagsCsv;
    if ($pumpersCsv) $qsArr['PumpersCsv'] = $pumpersCsv;

    $qs  = http_build_query($qsArr);
    $url = "example.com//example.com".BASE_DOMAIN."example.com/service_testprod.php?{$qs}";

    $emit('stage', 'fetch');
    $emit('log', "Fetch URL → {$url}");

    $rows = [];
    try {
      // Tenant guard enforces investor on all-lease EM; we just call.
      $rows = http_get_json($url, 18, 2, 500, []);
      $count = is_array($rows) ? count($rows) : 0;
      $emit('log', "Fetched {$count} rows (2-day window).");
    } catch (Throwable $e) {
      $emit('error', "Fetch failed: ".$e->getMessage());
      continue;
    }

    // Render email-safe matrix
    $emit('stage', 'render');
    [$tableHtml, $rowCount] = render_2day_matrix(is_array($rows)?$rows:[], $yday, $today);
    $emit('log', "Rendered matrix rows: {$rowCount}");

    if ($dryRun) {
      $emit('log', "Dry-run: skipping email send for {$sd}.");
      continue;
    }

    if (!empty($tos)) {
      $emit('stage', 'email_send');
      $subTenant = $name !== '' ? $name : $sd;
      $subject = "Daily Production ({$subTenant}) — {$today} vs {$yday} — {$rowCount} leases";
      $html    = email_shell("Daily production report for {$today} vs {$yday} ({$subTenant})", implode(', ',$tos), $tableHtml);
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
  $opts = getopt('', ['run::','dry-run::','only::','sub::','to::','as-user::','tags::','pumpers::']);
  $run     = array_key_exists('run', $opts);
  $dryRun  = array_key_exists('dry-run', $opts);

  // --only (or legacy --sub)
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

  $asUser     = !empty($opts['as-user']) ? trim((string)$opts['as-user']) : null;
  $tagsCsv    = !empty($opts['tags'])    ? trim((string)$opts['tags'])    : null;
  $pumpersCsv = !empty($opts['pumpers']) ? trim((string)$opts['pumpers']) : null;

  if ($run) {
    $lock = acquire_lock();
    if (!$lock) {
      ($GLOBALS['__EMITTER'])('log', 'SKIP: Another instance is running.');
      exit(0);
    }
    $emit = $GLOBALS['__EMITTER'];
    try {
      $emit('log', 'Initializing…');
      if ($only)      $emit('log', 'Limit to: '.implode(',', $only));
      else            $emit('log', 'Processing: ALL active tenants');
      if ($overrideTo)$emit('log', 'Override recipients via --to (' . implode(',', $overrideTo) . ')');
      if ($asUser)    $emit('log', 'AsUser (Investor): '.$asUser);
      if ($tagsCsv)   $emit('log', 'Tags   : '.$tagsCsv);
      if ($pumpersCsv)$emit('log', 'Pumpers: '.$pumpersCsv);

      do_run($emit, $dryRun, $only, $overrideTo, $asUser, $tagsCsv, $pumpersCsv);
    } catch (Throwable $e) {
      $emit('error', $e->getMessage());
      throw $e;
    } finally {
      release_lock($lock);
    }
    exit(0);
  }

  // Help text when cron accidentally omits --run
  echo "Usage: php ".basename(__FILE__)." --run [--dry-run] [--only=sub1,sub2] [--to=\"a@b,c@d\"] [--as-user=INV123] [--tags=\"Permian,Core\"] [--pumpers=\"u1,u2\"]\n";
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
  if ($ok) {
    $_SESSION['auth_ok'] = true;
    header('Location: ./'.basename(__FILE__)); exit;
  } else {
    $_SESSION['auth_err'] = 'Invalid credentials';
    header('Location: ?login=1'); exit;
  }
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
    // Web UI has no --to/filters override; use CLI for filters.
    do_run($emit, false, $only, null, null, null, null);
  } catch (Throwable $e) {
    $emit('error', $e->getMessage());
  }
  echo "--- end ---\n";
  exit;
}

$today = (new DateTimeImmutable('today'))->format('Y-m-d');
if (isset($_GET['login']) || !is_logged_in()) {
  $err = $_SESSION['auth_err'] ?? '';
  unset($_SESSION['auth_err']);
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
