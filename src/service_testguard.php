/*
 * NOTE: This file was sanitized on 2025-11-16.
 * Potentially sensitive literals (domains, emails, IPs, and secret-like assignments) were anonymized.
 * See docs/SECURITY.md for details.
 * Original filename: service_testguard.php
 */
require __DIR__ . '/../scripts/bootstrap_env.php';

<?php
declare(strict_types=1);

/**
 * Per-endpoint service guard:
 *  - Sets CORS headers.
 *  - Handles OPTIONS preflight without auth.
 *  - Allows same-source requests without credentials (browser same-origin OR server-local PHP).
 *  - Otherwise enforces API key OR Bearer token.
 */

require_once __DIR__ . 'example.com/functions/ogp_api_guard.php';

/* ---------- CORS ---------- */
$origin = isset($_SERVER['HTTP_ORIGIN']) ? (string)$_SERVER['HTTP_ORIGIN'] : '';
$allowOrigin = $origin !== '' ? $origin : ((isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https://' : 'http://') . ($_SERVER['HTTP_HOST'] ?? '*');

header('Vary: Origin');
header('Access-Control-Allow-Origin: ' . $allowOrigin);
header('Access-Control-Allow-Credentials: true');
header('Access-Control-Allow-Methods: GET, POST, PATCH, DELETE, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, Referer, X-Requested-With, Authorization, X-Api-Key, X-Internal-Request');
header('Access-Control-Max-Age: 86400');

/* Preflight passes without auth */
if (isset($_SERVER['REQUEST_METHOD']) && strtoupper((string)$_SERVER['REQUEST_METHOD']) === 'OPTIONS') {
    http_response_code(204);
    exit;
}

/* ---------- Enforce: same-source OR (API key / Bearer) ---------- */
ogp_require_same_source_or_api_or_bearer([
    // 'aud'    => ['prod','testprod','*'],
    // 'leeway' => 60,
]);
