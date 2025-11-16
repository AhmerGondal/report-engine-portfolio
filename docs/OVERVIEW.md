# Overview

This “Report Engine” portfolio collects a set of PHP scripts used for scheduling,
testing, and summarizing reports. The repository structure is intentionally simple:

- `src/` holds the scripts as-is (with file headers that note sanitization).
- `scripts/bootstrap_env.php` optionally loads `.env` with `vlucas/phpdotenv` if present.
- `.env.example` shows how to define environment variables used by sanitized assignments.

## Execution Model

Each script can be run standalone via `php src/<script>.php`. If your original
workflow involves cron/schedulers, you can wire those to the same entry points.

## Extending

- Add more scripts under `src/`.
- Factor shared functions into a small library file under `src/lib/` and include it across scripts.
- If you prefer Composer autoloading, define namespaces and update `composer.json` accordingly.
