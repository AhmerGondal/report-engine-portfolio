# Report Engine — Portfolio-Ready Repository

Modernized, sanitized, and documented showcase of a PHP “Report Engine.”  
All sensitive literals (hosts, emails, IPs, and secret-like assignments) have been **anonymized** automatically on 2025-11-16.

> **What’s inside?**
>
> - `src/` — Sanitized PHP sources from your original upload (file-level banners explain what was changed).
> - `docs/` — Overview and security notes.
> - `scripts/` — Lightweight environment bootstrap (optional).
> - `.env.example` — Copy to `.env` and adjust for your environment.
> - `.github/workflows/php.yml` — CI that lints PHP for syntax errors on push/PR.
>
> **Why sanitize?** To create a safe public portfolio while protecting credentials, internal hostnames, and contact data.

---

## Highlights

- **Privacy-first**: Strings that look like secrets are rerouted to `getenv('SANITIZED_*')` lookups or normalized to non-sensitive placeholders.
- **Drop-in**: Original file names preserved to keep familiarity.
- **Minimal**: No framework assumptions. Works with plain PHP 8+.
- **CI-ready**: Basic GitHub Actions for `php -l` linting.

---

## Quickstart

1. Clone/unzip this repo.
2. Create your environment file:

   ```bash
   cp .env.example .env
   # edit .env and set SANITIZED_* values as needed
   ```

3. (Optional) If you use Composer, install Dotenv for automatic loading:

   ```bash
   composer install
   ```

4. Run your scripts as you normally do, e.g.:

   ```bash
   php src/report_scheduler.php
   ```

> If your code referenced hardcoded credentials before, look for assignments that now read `getenv('SANITIZED_...') ?: ''`.  
> Provide values in your environment or `.env` file.

---

## Portfolio Notes

- **Anonymization scope**: URLs/domains replaced with `example.com`; emails -> `dev@example.com`; IPs -> `0.0.0.0`; suspicious `$password`, `$apiKey`, `$token`, `$user` assignments now consult environment variables.
- **Non-breaking intent**: Transformations are shallow and avoid restructuring logic.
- **Traceability**: See `docs/SECURITY.md` for what classes of data were sanitized and `docs/ANONYMIZATION_REPORT.md` for per-file counts.

---

## Local Development

- PHP 8.0+ recommended.
- If you don’t want Composer: you can manually export env vars before running a script:

  ```bash
  export SANITIZED_PASSWORD='example'
  export SANITIZED_API_KEY='example'
  php src/report_testtime_live.php
  ```

---

## License

This portfolio is MIT-licensed; see `LICENSE`.
