# Security & Anonymization

To enable safe, public sharing of this portfolio, the following rules were applied:

- **URLs** (`http://` or `https://`): domains replaced with `example.com`, preserving any path.
- **Quoted hostnames/domains**: strings that looked like `db.company.local` inside quotes are replaced with `example.com`.
- **Emails**: replaced with `dev@example.com`.
- **IPv4 literals** (inside quotes): replaced with `0.0.0.0`.
- **Secret-like assignments**: variables with names containing `pass`, `pwd`, `secret`, `token`, `key`, or `user` that were directly set to quoted strings were rewritten to use `getenv('SANITIZED_<VARNAME>') ?: ''`.

> **Note**: The process intentionally avoids aggressive refactors to reduce risk
> of breaking logic. You should still perform a quick manual review before publishing.

If a script expects certain credentials at runtime, provide them via environment
variables (shell or `.env`). See `.env.example`.
