/*
 * NOTE: This file was sanitized on 2025-11-16.
 * Potentially sensitive literals (domains, emails, IPs, and secret-like assignments) were anonymized.
 * See docs/SECURITY.md for details.
 * Original filename: service_testprod.php
 */
require __DIR__ . '/../scripts/bootstrap_env.php';

<?php
/**
 * /home2/ogendeav/public_html/src/service_testprod.php
 *
 * Thin endpoint: delegates CORS + auth + tenant binding to service_testguard.php,
 * then streams JSON rows produced by functions/ogp_queries_summary.php.
 *
 * Safety: For EM + LeaseID=~ALL~, require Investor impersonation (AsUser & AsRole=I) or an Investor session.
 *
 * Timezone: America/Monterrey
 */
declare(strict_types=1);
date_default_timezone_set('America/Chicago');
ini_set('display_errors', '0');
error_reporting(E_ALL);

/* DB + common requirements (establishes $db: mysqli) */
require_once __DIR__ . 'example.com/functions/ogp_required.php';
require_once __DIR__ . 'example.com/service_testguard.php';

/* Guard (CORS + same-source bypass + API/Bearer) */
require_once __DIR__ . 'example.com/functions/ogp_api_guard.php';

/* ───── Additional safety guard (independent of internal auth) ─────
   Block unfiltered all-lease EM runs unless impersonating Investor. */
$Rpt     = strtoupper(trim((string)($_GET['Rpt'] ?? 'EM')));
$LeaseID = trim((string)($_GET['LeaseID'] ?? '~ALL~'));
$AsRole  = strtoupper(trim((string)($_GET['AsRole'] ?? '')));
$AsUser  = trim((string)($_GET['AsUser'] ?? ''));

$hasInvestorSession = (!empty($_SESSION['ogp_role']) && $_SESSION['ogp_role']==='I' && !empty($_SESSION['ogp_user']));
if ($Rpt === 'EM' && $LeaseID === '~ALL~') {
    $hasAsUser = ($AsRole === 'I' && $AsUser !== '');
    if (!$hasAsUser && !$hasInvestorSession) {
        header('Content-Type: application/json; charset=utf-8');
        http_response_code(400);
        echo json_encode([
            'ok'    => false,
            'error' => 'Investor impersonation required for all-lease EM runs. Pass AsUser=...&AsRole=I.'
        ], JSON_UNESCAPED_SLASHES);
        exit;
    }
}

/* Business query producer (expects $db; clamp to tenant using $TENANT_ID) */
require_once __DIR__ . 'example.com/functions/ogp_queries_summary.php';

/* ───────────── Output ───────────── */
header('Content-Type: application/json; charset=utf-8');

if (!isset($getHistory) || !($getHistory instanceof mysqli_result)) {
    http_response_code(500);
    echo json_encode(['success' => false, 'error' => 'internal: $getHistory missing or invalid'], JSON_UNESCAPED_SLASHES);
    exit;
}

if (method_exists($getHistory, 'data_seek')) { @$getHistory->data_seek(0); }

try {
    $out = [];
    while ($row = $getHistory->fetch_assoc()) { $out[] = $row; }
    echo json_encode($out, JSON_UNESCAPED_SLASHES);
} catch (Throwable $e) {
    http_response_code(500);
    echo json_encode(['success' => false, 'error' => 'internal error'], JSON_UNESCAPED_SLASHES);
    error_log('[service_testprod] output error: '.$e->getMessage());
}
