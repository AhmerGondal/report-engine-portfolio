<?php
// Optional: load .env if vlucas/phpdotenv is installed; safe to ignore if not present.
$autoloadPath = __DIR__ . '/../vendor/autoload.php';
if (file_exists($autoloadPath)) {
    require $autoloadPath;
    if (class_exists('Dotenv\Dotenv')) {
        $dotenv = Dotenv\Dotenv::createImmutable(dirname(__DIR__));
        $dotenv->safeLoad();
    }
}
// No-op otherwise: getenv(...) still works if you export variables in your shell.
