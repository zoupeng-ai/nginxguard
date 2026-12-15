# NginxGuard — Launch Kit

## Positioning
- **One-liner:** Zero-dependency static Nginx security, reverse-proxy & performance auditor (`NGX001–NGX018`) with a 100% browser-offline workbench and CI fail-on gate.
- **Core Differentiator:** Catches subtle multi-scope Nginx footguns that generic linters miss — Off-by-Slash `alias` path traversal (`NGX001`), silent `add_header` inheritance wipeouts (`NGX002`), `$uri` CRLF header injection (`NGX003`), dynamic `proxy_pass` SSRF (`NGX004`), and reflected CORS with credentials (`NGX012`).

## Show HN / DevOps Launch Copy
> **Show HN: NginxGuard — Offline static auditor for Nginx footguns (Off-by-Slash, add_header wipeouts, CRLF, SSRF)**
>
> Most production Nginx vulnerabilities aren't syntax errors — `nginx -t` happily passes an off-by-slash `alias` traversal (`location /static { alias /var/www/app/; }`) or a child `add_header Cache-Control` that silently wipes out parent `HSTS` and `X-Content-Type-Options`.
>
> I built **NginxGuard**: a zero-dependency Node.js ESM CLI and 100% client-side offline browser workbench that parses `nginx.conf` into a line-accurate nested-block AST and checks 18 real production rules (`NGX001–NGX018`), outputs a 0–100 score + Markdown PR report, and ships a Grade A+ hardened reverse-proxy generator.

## Quick Verification Checklist
- `npm run sync-docs` keeps `docs/assets/*.mjs` byte-identical to `src/*.mjs`
- `npm test` verifies AST parser, all 18 rules, zero false positives on the hardened preset (`100/100 Grade A+`), CLI exit codes (`0` vs `2`), and zero-CDN / zero-`fetch` browser hygiene
- Pure MIT open-source repository
