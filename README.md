# NginxGuard

> Zero-dependency, offline-first static Nginx security, reverse-proxy & performance auditor (`NGX001–NGX018`) — Node.js ESM CLI + 100% Client-Side Browser Workbench.

Nginx misconfigurations routinely ship silently to production: an off-by-slash `alias` rule exposes `/etc/passwd` or `.env`, a single `add_header Cache-Control` inside a `location` block silently wipes parent `HSTS`/`CSP`/`X-Content-Type-Options` headers, `$uri` in `return` allows CRLF response splitting, and dynamic `proxy_pass` creates an instant SSRF open proxy.

**NginxGuard** parses `nginx.conf` into a line-accurate nested-block AST (`http` / `server` / `location` / `upstream` / `if` / `limit_except`) and audits all **18 high-signal production rules** locally with **zero runtime npm dependencies**, **zero external CDNs**, and **zero network calls**.

---

## Rule Matrix (`NGX001–NGX018`)

| Rule | Severity | Category | What It Catches |
| :--- | :--- | :--- | :--- |
| `NGX001` | **Critical** | Path Traversal | Off-by-Slash `alias` traversal (`location /static { alias /var/www/app/; }`) |
| `NGX002` | **High** | Header Security | `add_header` inheritance silent wipeout in child blocks |
| `NGX003` | **Critical** | Injection | Decoded `$uri` / `$document_uri` CRLF header injection in `return`/`rewrite`/`add_header` |
| `NGX004` | **Critical** | SSRF | Dynamic user-controlled `proxy_pass` SSRF / open proxy (`http://$arg_url`, `$http_host`) |
| `NGX005` | **High** | Path Normalization | `merge_slashes off;` enabling `//` prefix ACL bypass |
| `NGX006` | **Critical** | TLS / Crypto | Deprecated `ssl_protocols` (`SSLv3`, `TLSv1`, `TLSv1.1`) or weak ciphers (`RC4`, `MD5`, `3DES`, `EXPORT`, `NULL`) |
| `NGX007` | **Medium** | Info Disclosure | `server_tokens on;` or missing `server_tokens off;` |
| `NGX008` | **High** | Info Disclosure | `autoindex on;` exposing directory listings |
| `NGX009` | **High** | Secret Exposure | Missing hidden dotfile deny rule (`location ~ /\.(?!well-known) { deny all; }`) for `.git`/`.env` |
| `NGX010` | **Medium** | DoS Resilience | Missing rate limiting (`limit_req_zone` / `limit_req`) |
| `NGX011` | **High** | DoS Resilience | Unbounded `client_max_body_size 0;` or missing `client_body_timeout` / `client_header_timeout` |
| `NGX012` | **Critical** | CORS | Reflected `$http_origin` or wildcard `*` with `Access-Control-Allow-Credentials: true` |
| `NGX013` | **Critical / Medium** | Filesystem | Dangerous system `root /;` or `root /etc;`, or redundant `root` inside `location` |
| `NGX014` | **Medium** | Reverse Proxy | `proxy_pass` missing `proxy_set_header Host`, `X-Forwarded-Proto`, or `proxy_http_version 1.1` |
| `NGX015` | **High** | Header Security | HTTPS server missing `Strict-Transport-Security`, `X-Content-Type-Options`, or `Referrer-Policy` |
| `NGX016` | **High** | Transport Security | Plaintext HTTP port 80 server serving traffic without 301 HTTPS redirect |
| `NGX017` | **High** | Metrics Exposure | Unrestricted `stub_status` endpoint missing `allow 127.0.0.1; deny all;` |
| `NGX018` | **Info** | Hardening & Perf | Missing `gzip on;` or `proxy_pass` missing `proxy_hide_header X-Powered-By;` |

---

## Quick Start (CLI)

Requires Node.js 20+ with zero `npm install` needed:

```bash
# Audit an existing nginx.conf
node bin/nginxguard.mjs audit /etc/nginx/nginx.conf

# Run built-in vulnerable demo
npm run demo

# Output GitHub-flavored Markdown PR report
node bin/nginxguard.mjs audit ./nginx.conf --md

# CI Gate: exit code 2 when any High or Critical finding is detected
node bin/nginxguard.mjs audit ./nginx.conf --json --fail-on high
```

### Programmatic API (Pure ESM)

```js
import { auditNginxConfig, formatMarkdownReport, shouldFailGate } from './src/analyzer.mjs';
import { generateHardenedSnippet } from './src/remediation.mjs';

const report = auditNginxConfig(source, { fileName: 'nginx.conf', failOn: 'high' });
console.log(report.score, report.grade, report.counts);
if (shouldFailGate(report, 'high')) process.exit(2);
```

---

## Interactive Offline Workbench

Open `docs/index.html` directly or serve `docs/` with any static server:
- Bilingual **EN / 中文** toggle
- 4 built-in presets (including a **100/100 Grade A+** hardened production reverse-proxy preset)
- Inline SVG severity distribution chart & filter pills
- One-click **Copy Hardened `nginx.conf`**, **Copy Markdown PR Report**, and **Export JSON**

---

## Testing & Verification

```bash
npm run sync-docs
npm test
```

## License

[MIT](./LICENSE)
