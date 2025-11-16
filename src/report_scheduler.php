/*
 * NOTE: This file was sanitized on 2025-11-16.
 * Potentially sensitive literals (domains, emails, IPs, and secret-like assignments) were anonymized.
 * See docs/SECURITY.md for details.
 * Original filename: report_scheduler.php
 */
require __DIR__ . '/../scripts/bootstrap_env.php';

#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * report_scheduler.php — REGEN 2025-11-10
 * Runs every minute; dispatches due scheduled reports.
 * - Per-row timezone respected; daily/weekly/monthly.
 * - Appends --as-user / --tags / --pumpers when present.
 * - If any investor is configured (filter_user or investorRecipientUserIDs),
 *     enforces that exactly one investor is resolved and passed as --as-user.
 * - Logs a compact filter summary in scheduled_report_logs.message.
 */

ini_set('display_errors', '0');
error_reporting(E_ALL);
mb_internal_encoding('UTF-8');
set_time_limit(0);
umask(0002);

const LOG_DIR   = '/home2/ogendeav/logs';
const ERR_LOG   = LOG_DIR . 'example.com/report_scheduler.errors.log';
const LOCK_DIR  = '/home2/ogendeav/tmp/report_locks';
const LOCK_NAME = 'example.com';

@mkdir(LOG_DIR, 0775, true);
@mkdir(LOCK_DIR, 0775, true);
ini_set('log_errors', '1');
ini_set('error_log', ERR_LOG);

$DB = [
  'host' => 'localhost',
  'port' => 3306,
  'db'   => 'ogendeav_clients',
  'user' => 'ogendeav_clients',
  'pass' => '$q&I^WN85iYi',
];

/* ───────── DB / Lock / Helpers ───────── */
function db(): mysqli {
  global $DB;
  $m = @new mysqli($DB['host'],$DB['user'],$DB['pass'],$DB['db'],$DB['port']);
  if ($m->connect_errno) { error_log('DB connect error: '.$m->connect_error); throw new RuntimeException('DB connect: '.$m->connect_error); }
  $m->set_charset('utf8mb4'); return $m;
}

function nowUtc(): DateTimeImmutable { return new DateTimeImmutable('now', new DateTimeZone('UTC')); }

/** @return resource|null */
function lock_acquire() {
  $f = fopen(LOCK_DIR.'/'.LOCK_NAME,'c+');
  if (!$f) return null;
  if (!flock($f, LOCK_EX|LOCK_NB)) { fclose($f); return null; }
  ftruncate($f,0); fwrite($f,(string)getmypid()); fflush($f);
  return $f;
}
function lock_release($f): void { if ($f) { flock($f, LOCK_UN); fclose($f); } }

function parseDays(?string $csv): array {
  if (!$csv) return [];
  $out=[]; foreach(preg_split('/[,\s]+/',$csv) as $p){ $p=trim($p); if($p==='')continue; $n=(int)$p; if($n>=0&&$n<=6)$out[]=$n; }
  return array_values(array_unique($out));
}

/** Compute next run (in UTC) strictly after $refUtc, respecting row timezone. */
function compute_next_run(array $row, DateTimeImmutable $refUtc): DateTimeImmutable {
  $tz = new DateTimeZone($row['timezone'] ?: 'America/Chicago');
  $refLocal = $refUtc->setTimezone($tz);

  $h=(int)$row['time_hour']; $m=(int)$row['time_minute'];
  $freq=(string)$row['frequency']; $days=parseDays($row['days_of_week'] ?? null);
  $dom=max(1,min(28,(int)($row['day_of_month'] ?? 1)));

  $bump=function(DateTimeImmutable $d)use($h,$m,$tz){
    return new DateTimeImmutable($d->format('Y-m-d').sprintf(' %02d:%02d:00',$h,$m), $tz);
  };

  if ($freq==='daily') {
    $n=$bump($refLocal); if($n<=$refLocal) $n=$n->modify('+1 day');
    return $n->setTimezone(new DateTimeZone('UTC'));
  }

  if ($freq==='weekly') {
    $allowed=$days ?: [0,1,2,3,4,5,6]; $c=$refLocal;
    for($i=0;$i<14;$i++){ $t=$bump($c); $dow=(int)$t->format('w');
      if(in_array($dow,$allowed,true) && $t>$refLocal) return $t->setTimezone(new DateTimeZone('UTC'));
      $c=$c->modify('+1 day');
    }
    return $bump($refLocal->modify('+1 week'))->setTimezone(new DateTimeZone('UTC'));
  }

  // monthly
  $y=(int)$refLocal->format('Y'); $mo=(int)$refLocal->format('n');
  $mk=function(int $Y,int $M)use($dom,$h,$m,$tz){
    return new DateTimeImmutable(sprintf('%04d-%02d-%02d %02d:%02d:00',$Y,$M,$dom,$h,$m),$tz);
  };
  $cand=$mk($y,$mo); if($cand<=$refLocal){ if($mo===12){$y++;$mo=1;} else {$mo++;} $cand=$mk($y,$mo); }
  return $cand->setTimezone(new DateTimeZone('UTC'));
}

/** Prepared exec with fallback logging */
function stmt_exec(mysqli $db, string $sql, string $types, array $params): bool {
  $st = $db->prepare($sql);
  if (!$st) { error_log('prepare() failed: '.$db->error.' | '.$sql); return false; }
  $ok = @$st->bind_param($types, ...$params);
  if (!$ok) { error_log('bind_param() failed: '.$st->error.' | '.$sql); @$st->close(); return false; }
  $ok = @$st->execute();
  if (!$ok) { error_log('execute() failed: '.$st->error.' | '.$sql); @$st->close(); return false; }
  @$st->close(); return true;
}

/** Minimal escape insert fallback */
function escaped_exec(mysqli $db, string $table, array $kv): bool {
  $cols=[]; $vals=[];
  foreach($kv as $k=>$v){
    $cols[]='`'.$db->real_escape_string($k).'`';
    $vals[] = $v===null ? 'NULL' : "'".$db->real_escape_string((string)$v)."'";
  }
  $sql="INSERT INTO `{$table}` (".implode(',',$cols).") VALUES (".implode(',',$vals).")";
  $ok=$db->query($sql); if(!$ok) error_log('escaped_exec failed: '.$db->error.' | '.$sql);
  return (bool)$ok;
}

/** Short one-line filter summary for logs */
function summarize_filters(?string $asUser, ?string $tags, ?string $pumpers): string {
  $p=[]; if($asUser)$p[]='as='.$asUser; if($tags)$p[]='tags='.$tags; if($pumpers)$p[]='pumpers='.$pumpers; return implode(' ', $p);
}

/** CSV → unique trimmed array */
function csv_list(string $raw): array {
  return array_values(array_unique(array_filter(array_map('trim', preg_split('/[,\s;]+/', $raw)))));
}

/** Write run log row (with fallback) */
function log_run(mysqli $db, int $sid, string $sub, string $code, string $recips, string $status, string $msg, ?DateTimeImmutable $started=null): void {
  $startedAt = ($started ?? nowUtc())->format('Y-m-d H:i:s');
  $recips=mb_substr($recips,0,500); $status=mb_substr($status,0,32); $msg=mb_substr($msg,0,1000);

  $sql="INSERT INTO scheduled_report_logs (scheduled_id, subdomain, report_code, recipients, started_at, finished_at, status, message)
        VALUES (?,?,?,?, ?, NOW(), ?, ?)";
  if (!stmt_exec($db,$sql,'issssss',[$sid,$sub,$code,$recips,$startedAt,$status,$msg])) {
    escaped_exec($db,'scheduled_report_logs',[
      'scheduled_id'=>$sid,'subdomain'=>$sub,'report_code'=>$code,'recipients'=>$recips,
      'started_at'=>$startedAt,'finished_at'=>date('Y-m-d H:i:s'),'status'=>$status,'message'=>$msg
    ]);
  }
}

/* ───────── Runner ───────── */
function run_due_jobs(): void {
  $lock = lock_acquire(); if(!$lock) return;

  $db = db();
  $nowUtc = nowUtc()->format('Y-m-d H:i:s');

  $st = $db->prepare(
    "SELECT * FROM scheduled_reports
      WHERE enabled=1 AND (next_run_at IS NULL OR next_run_at <= ?)
      ORDER BY COALESCE(next_run_at,'1970-01-01 00:00:00') ASC, id ASC
      LIMIT 200"
  );
  if(!$st){ error_log('prepare(select due) failed: '.$db->error); $db->close(); lock_release($lock); return; }
  $st->bind_param('s',$nowUtc); $st->execute(); $rs=$st->get_result();

  while ($row = $rs->fetch_assoc()) {
    $sid=(int)$row['id'];
    $sub=(string)$row['subdomain'];
    $code=(string)$row['report_code']; // 'PROD' or 'TIME'
    $recipRaw=trim((string)$row['recipients']);

    // Filters from DB
    $filterUser = trim((string)($row['filter_user'] ?? ''));                 // single investor
    $invCsvRaw  = trim((string)($row['investorRecipientUserIDs'] ?? ''));    // CSV of investor IDs
    $tagsCsv    = trim((string)($row['filter_tags'] ?? ''));
    $pmpCsv     = trim((string)($row['filter_pumper'] ?? ''));

    // Determine investor requirement
    $investorRequired = ($filterUser !== '') || ($invCsvRaw !== '');
    $asUser = $filterUser;
    if ($asUser === '' && $invCsvRaw !== '') {
      $ids = csv_list($invCsvRaw);
      if (count($ids) === 1) {
        $asUser = $ids[0];
      } elseif (count($ids) > 1) {
        $msg = 'guard=INV_REQUIRED multiple investorRecipientUserIDs; set filter_user or split rows';
        log_run($db,$sid,$sub,$code,$recipRaw,'FAIL',$msg, nowUtc());
        // set next run to avoid tight loop
        $next = compute_next_run($row, nowUtc())->format('Y-m-d H:i:s');
        stmt_exec($db,"UPDATE scheduled_reports SET last_run_at=NOW(), next_run_at=? WHERE id=?",'si',[$next,$sid]);
        continue;
      }
    }
    if ($investorRequired && $asUser === '') {
      $msg = 'guard=INV_REQUIRED missing as-user';
      log_run($db,$sid,$sub,$code,$recipRaw,'FAIL',$msg, nowUtc());
      $next = compute_next_run($row, nowUtc())->format('Y-m-d H:i:s');
      stmt_exec($db,"UPDATE scheduled_reports SET last_run_at=NOW(), next_run_at=? WHERE id=?",'si',[$next,$sid]);
      continue;
    }

    // timezone normalization for next-run math
    $row['timezone'] = (string)($row['timezone'] ?? '') ?: 'America/Chicago';

    // choose script
    $php = PHP_BINARY ?: 'php';
    $script = ($code === 'PROD')
      ? __DIR__.'example.com/report_testprod_live.php'
      : __DIR__.'example.com/report_testtime_live.php';

    if (!is_file($script)) {
      $fs = summarize_filters($asUser,$tagsCsv,$pmpCsv);
      log_run($db,$sid,$sub,$code,$recipRaw,'FAIL','Script not found: '.$script.($fs?' | '.$fs:''), nowUtc());
      $next = compute_next_run($row, nowUtc())->format('Y-m-d H:i:s');
      stmt_exec($db,"UPDATE scheduled_reports SET last_run_at=NOW(), next_run_at=? WHERE id=?",'si',[$next,$sid]);
      continue;
    }

    // normalize recipients to commas
    $to = implode(',', csv_list($recipRaw));

    // build command
    $cmd = sprintf('%s %s --run --only=%s --to="%s"',
      escapeshellcmd($php),
      escapeshellarg($script),
      escapeshellarg($sub),
      addcslashes($to,'"')
    );
    if ($asUser !== '')  $cmd .= ' --as-user=' . escapeshellarg($asUser);
    if ($tagsCsv !== '') $cmd .= ' --tags='    . escapeshellarg($tagsCsv);
    if ($pmpCsv  !== '') $cmd .= ' --pumpers=' . escapeshellarg($pmpCsv);
    $cmd .= ' 2>&1';

    // exec
    $output=[]; $rc=0; exec($cmd,$output,$rc);
    $outStr = mb_substr(implode("\n",$output), 0, 2000);

    $fs = summarize_filters($asUser,$tagsCsv,$pmpCsv);
    $msg = ($rc===0 ? 'sent' : "rc={$rc}") . ($fs ? " | {$fs}" : "") . ($rc!==0 ? ("\n".$outStr) : '');
    log_run($db,$sid,$sub,$code,$to,$rc===0?'OK':'FAIL',$msg, nowUtc());

    // next-run
    $next = compute_next_run($row, nowUtc())->format('Y-m-d H:i:s');
    stmt_exec($db,"UPDATE scheduled_reports SET last_run_at=NOW(), next_run_at=? WHERE id=?",'si',[$next,$sid]);
  }

  $st->close();
  $db->close();
  lock_release($lock);
}

run_due_jobs();
