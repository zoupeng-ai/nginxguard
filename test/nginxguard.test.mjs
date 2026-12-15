import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { tokenizeNginx, parseNginxConfig } from '../src/parser.mjs';
import { auditNginxConfig, formatMarkdownReport, shouldFailGate, RULE_CATALOG } from '../src/analyzer.mjs';
import { PRESETS, generateHardenedSnippet } from '../src/remediation.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'bin', 'nginxguard.mjs');

function ruleIds(source) {
  return auditNginxConfig(source).findings.map((f) => f.id);
}

test('1. AST parser handles nested blocks, comments, quoted strings, and exact 1-based lines', () => {
  const src = `# leading comment
http {
    server_tokens off;
    server {
        listen 443 ssl;
        add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;
        location /api/ {
            proxy_pass http://127.0.0.1:8080;
        }
    }
}`;
  const ast = parseNginxConfig(src);
  assert.equal(ast.type, 'root');
  assert.equal(ast.children.length, 1);
  const http = ast.children[0];
  assert.equal(http.name, 'http');
  assert.equal(http.line, 2);
  const server = http.children.find((c) => c.name === 'server');
  assert.equal(server.line, 4);
  const addHeader = server.children.find((c) => c.name === 'add_header');
  assert.equal(addHeader.line, 6);
  assert.equal(addHeader.args[0], 'Strict-Transport-Security');
  assert.equal(addHeader.args[1], 'max-age=63072000; includeSubDomains');
  const loc = server.children.find((c) => c.name === 'location');
  assert.equal(loc.line, 7);
  assert.equal(loc.children[0].line, 8);
});

test('2. AST parser supports multiline directives and regex quantifier braces', () => {
  const src = `http {
    server {
        location ~ /\\.(?!well-known) {
            deny all;
        }
        add_header Content-Security-Policy
            "default-src 'self'"
            always;
    }
}`;
  const tokens = tokenizeNginx(src);
  assert.ok(tokens.length > 0);
  const ast = parseNginxConfig(src);
  const server = ast.children[0].children[0];
  const loc = server.children[0];
  assert.equal(loc.name, 'location');
  assert.equal(loc.rawArgs, '~ /\\.(?!well-known)');
  const csp = server.children[1];
  assert.equal(csp.name, 'add_header');
  assert.equal(csp.line, 6);
  assert.equal(csp.args[0], 'Content-Security-Policy');
});

test('3. RULE_CATALOG exposes exactly 18 rules NGX001-NGX018', () => {
  assert.equal(RULE_CATALOG.length, 18);
  assert.equal(RULE_CATALOG[0].id, 'NGX001');
  assert.equal(RULE_CATALOG[17].id, 'NGX018');
});

test('4. NGX001 detects Off-by-Slash alias path traversal and ignores matched trailing slashes', () => {
  const vuln = `http { server { location /static { alias /var/www/app/; } } }`;
  const rep = auditNginxConfig(vuln);
  const ngx001 = rep.findings.find((f) => f.id === 'NGX001');
  assert.ok(ngx001);
  assert.equal(ngx001.severity, 'critical');

  const safe = `http { server { location /static/ { alias /var/www/app/; } } }`;
  assert.ok(!ruleIds(safe).includes('NGX001'));
});

test('5. NGX002 detects add_header inheritance silent wipeout in child location', () => {
  const src = `http {
    server {
        listen 443 ssl;
        add_header Strict-Transport-Security "max-age=63072000" always;
        add_header X-Content-Type-Options "nosniff" always;
        location /assets/ {
            add_header Cache-Control "public, max-age=3600";
        }
    }
}`;
  const rep = auditNginxConfig(src);
  const f = rep.findings.find((x) => x.id === 'NGX002');
  assert.ok(f);
  assert.equal(f.severity, 'high');
  assert.equal(f.line, 7);
  assert.match(f.explanation, /Strict-Transport-Security/);
});

test('6. NGX003 detects $uri and $document_uri CRLF header injection (allows $request_uri)', () => {
  const vuln1 = `http { server { return 302 https://example.com$uri; } }`;
  const vuln2 = `http { server { add_header X-Path $document_uri; } }`;
  const safe = `http { server { return 301 https://$host$request_uri; } }`;
  assert.ok(ruleIds(vuln1).includes('NGX003'));
  assert.ok(ruleIds(vuln2).includes('NGX003'));
  assert.ok(!ruleIds(safe).includes('NGX003'));
});

test('7. NGX004 detects dynamic proxy_pass SSRF / Open Proxy', () => {
  const vuln = `http { server { location /p { proxy_pass http://$arg_url; } } }`;
  const vulnHost = `http { server { location /h { proxy_pass https://$http_host/api; } } }`;
  const safe = `http { server { location /p { proxy_pass http://127.0.0.1:8080; } } }`;
  assert.ok(ruleIds(vuln).includes('NGX004'));
  assert.ok(ruleIds(vulnHost).includes('NGX004'));
  assert.ok(!ruleIds(safe).includes('NGX004'));
});

test('8. NGX005 detects merge_slashes off', () => {
  const vuln = `http { merge_slashes off; server { listen 443 ssl; } }`;
  assert.ok(ruleIds(vuln).includes('NGX005'));
});

test('9. NGX006 detects insecure TLS protocols (SSLv3/TLSv1/TLSv1.1)', () => {
  const vuln = `http { server { listen 443 ssl; ssl_protocols TLSv1 TLSv1.1 TLSv1.2; } }`;
  const safe = `http { server { listen 443 ssl; ssl_protocols TLSv1.2 TLSv1.3; } }`;
  assert.ok(ruleIds(vuln).includes('NGX006'));
  assert.ok(!ruleIds(safe).includes('NGX006'));
});

test('10. NGX006 detects weak TLS ciphers (RC4/MD5/3DES/EXPORT/NULL) while allowing negated !aNULL', () => {
  const vuln = `http { server { listen 443 ssl; ssl_ciphers HIGH:RC4:MD5:!aNULL; } }`;
  const safe = `http { server { listen 443 ssl; ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:!aNULL:!MD5; } }`;
  assert.ok(ruleIds(vuln).includes('NGX006'));
  assert.ok(!ruleIds(safe).includes('NGX006'));
});

test('11. NGX007 detects server_tokens on and missing server_tokens off', () => {
  assert.ok(ruleIds(`http { server_tokens on; }`).includes('NGX007'));
  assert.ok(ruleIds(`http { server { listen 443 ssl; } }`).includes('NGX007'));
  assert.ok(!ruleIds(`http { server_tokens off; }`).includes('NGX007'));
});

test('12. NGX008 detects autoindex on', () => {
  assert.ok(ruleIds(`http { server { autoindex on; } }`).includes('NGX008'));
  assert.ok(!ruleIds(`http { server { autoindex off; } }`).includes('NGX008'));
});

test('13. NGX009 detects missing hidden dotfile deny rule (.git/.env)', () => {
  const vuln = `http { server { listen 443 ssl; root /var/www/app; } }`;
  const safe = `http { server { listen 443 ssl; location ~ /\\.(?!well-known) { deny all; } } }`;
  assert.ok(ruleIds(vuln).includes('NGX009'));
  assert.ok(!ruleIds(safe).includes('NGX009'));
});

test('14. NGX010 detects missing rate limiting (limit_req_zone / limit_req)', () => {
  assert.ok(ruleIds(`http { server { listen 443 ssl; } }`).includes('NGX010'));
  assert.ok(
    !ruleIds(`http { limit_req_zone $binary_remote_addr zone=z:10m rate=10r/s; server { listen 443 ssl; } }`).includes(
      'NGX010'
    )
  );
});

test('15. NGX011 detects client_max_body_size 0 and missing Slowloris timeouts', () => {
  const vuln = `http { client_max_body_size 0; }`;
  const rep = auditNginxConfig(vuln);
  const ngx011 = rep.findings.filter((f) => f.id === 'NGX011');
  assert.equal(ngx011.length, 2);
});

test('16. NGX012 detects reflected $http_origin or * CORS with Access-Control-Allow-Credentials true', () => {
  const reflected = `http { server { location /api {
    add_header Access-Control-Allow-Origin $http_origin;
    add_header Access-Control-Allow-Credentials true;
  } } }`;
  const wildcard = `http { server { location /api {
    add_header Access-Control-Allow-Origin *;
    add_header Access-Control-Allow-Credentials true;
  } } }`;
  assert.ok(ruleIds(reflected).includes('NGX012'));
  assert.ok(ruleIds(wildcard).includes('NGX012'));
});

test('17. NGX013 detects dangerous system root (/ or /etc) as critical', () => {
  const rep = auditNginxConfig(`http { server { root /etc; } }`);
  const f = rep.findings.find((x) => x.id === 'NGX013');
  assert.ok(f);
  assert.equal(f.severity, 'critical');
});

test('18. NGX013 detects redundant root inside location when server already defines root as medium', () => {
  const rep = auditNginxConfig(`http { server { root /var/www/app; location /sub { root /var/www/alt; } } }`);
  const f = rep.findings.find((x) => x.id === 'NGX013');
  assert.ok(f);
  assert.equal(f.severity, 'medium');
});

test('19. NGX014 detects proxy_pass missing Host, X-Forwarded-Proto, or proxy_http_version 1.1', () => {
  const vuln = `http { server { location /api { proxy_pass http://127.0.0.1:8080; } } }`;
  const rep = auditNginxConfig(vuln);
  const f = rep.findings.find((x) => x.id === 'NGX014');
  assert.ok(f);
  assert.match(f.explanation, /Host/);
  assert.match(f.explanation, /X-Forwarded-Proto/);
  assert.match(f.explanation, /proxy_http_version 1\.1/);
});

test('20. NGX015 detects HTTPS server missing core security headers', () => {
  const vuln = `http { server { listen 443 ssl; server_name a.example.com; } }`;
  const rep = auditNginxConfig(vuln);
  const f = rep.findings.find((x) => x.id === 'NGX015');
  assert.ok(f);
  assert.match(f.snippet, /Strict-Transport-Security/);
  assert.match(f.snippet, /X-Content-Type-Options/);
  assert.match(f.snippet, /Referrer-Policy/);
});

test('21. NGX016 detects plaintext HTTP port 80 server without HTTPS redirect', () => {
  const vuln = `http { server { listen 80; server_name a.example.com; root /var/www/app; } }`;
  const safe = `http { server { listen 80; server_name a.example.com; return 301 https://$host$request_uri; } }`;
  assert.ok(ruleIds(vuln).includes('NGX016'));
  assert.ok(!ruleIds(safe).includes('NGX016'));
});

test('22. NGX017 detects unrestricted stub_status without deny all', () => {
  const vuln = `http { server { location /status { stub_status; } } }`;
  const safe = `http { server { location /status { stub_status; allow 127.0.0.1; deny all; } } }`;
  assert.ok(ruleIds(vuln).includes('NGX017'));
  assert.ok(!ruleIds(safe).includes('NGX017'));
});

test('23. NGX018 detects missing gzip on and missing proxy_hide_header X-Powered-By', () => {
  const vuln = `http { server { location /api { proxy_pass http://127.0.0.1:8080; } } }`;
  const rep = auditNginxConfig(vuln);
  const ngx018 = rep.findings.filter((f) => f.id === 'NGX018');
  assert.equal(ngx018.length, 2);
});

test('24. Hardened production reverse-proxy preset achieves strict 100/100 Grade A+ with zero findings', () => {
  const rep = auditNginxConfig(PRESETS.hardenedReverseProxy.content, { fileName: 'hardened.conf' });
  assert.equal(rep.totalFindings, 0, `Unexpected findings: ${JSON.stringify(rep.findings, null, 2)}`);
  assert.equal(rep.score, 100);
  assert.equal(rep.grade, 'A+');
  assert.equal(generateHardenedSnippet(), PRESETS.hardenedReverseProxy.content);
});

test('25. The 3 vulnerable built-in presets collectively exercise all 18 rules (NGX001-NGX018)', () => {
  const covered = new Set();
  for (const key of ['offBySlashHeaderWipeout', 'openProxyWeakTls', 'plaintextUnboundedDos']) {
    const rep = auditNginxConfig(PRESETS[key].content);
    for (const f of rep.findings) covered.add(f.id);
  }
  for (let n = 1; n <= 18; n += 1) {
    const id = `NGX${String(n).padStart(3, '0')}`;
    assert.ok(covered.has(id), `Expected presets to cover ${id}`);
  }
});

test('26. formatMarkdownReport and shouldFailGate behave deterministically', () => {
  const rep = auditNginxConfig(PRESETS.offBySlashHeaderWipeout.content, { fileName: 'prod.conf' });
  const md = formatMarkdownReport(rep);
  assert.match(md, /## NginxGuard Audit Report/);
  assert.match(md, /NGX001/);
  assert.equal(shouldFailGate(rep, 'critical'), true);
  assert.equal(shouldFailGate(rep, 'none'), false);

  const clean = auditNginxConfig(PRESETS.hardenedReverseProxy.content);
  assert.equal(shouldFailGate(clean, 'info'), false);
});

test('27. CLI demo & audit exit codes: exit 2 when --fail-on gate trips, exit 0 on hardened config', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nginxguard-cli-'));
  try {
    const cleanPath = path.join(tmpDir, 'hardened.conf');
    fs.writeFileSync(cleanPath, PRESETS.hardenedReverseProxy.content, 'utf8');

    const passRes = spawnSync(process.execPath, [CLI_PATH, 'audit', cleanPath, '--json', '--fail-on', 'high'], {
      encoding: 'utf8',
    });
    assert.equal(passRes.status, 0);
    const parsedPass = JSON.parse(passRes.stdout);
    assert.equal(parsedPass.score, 100);
    assert.equal(parsedPass.grade, 'A+');

    const failRes = spawnSync(process.execPath, [CLI_PATH, 'demo', '--fail-on', 'critical'], {
      encoding: 'utf8',
    });
    assert.equal(failRes.status, 2);
    assert.match(failRes.stdout, /NGX001/);

    const mdRes = spawnSync(process.execPath, [CLI_PATH, 'demo', '--md'], { encoding: 'utf8' });
    assert.equal(mdRes.status, 0);
    assert.match(mdRes.stdout, /\| Rule \| Severity \| Line \|/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('28. docs/assets/*.mjs are strictly byte-identical to src/*.mjs', () => {
  for (const file of ['parser.mjs', 'analyzer.mjs', 'remediation.mjs']) {
    const srcContent = fs.readFileSync(path.join(ROOT, 'src', file), 'utf8');
    const docsContent = fs.readFileSync(path.join(ROOT, 'docs', 'assets', file), 'utf8');
    assert.equal(docsContent, srcContent, `docs/assets/${file} is out of sync with src/${file}`);
  }
});

test('29. docs/index.html has zero external CDNs, zero fetch() calls, and valid inline ESM syntax', () => {
  const html = fs.readFileSync(path.join(ROOT, 'docs', 'index.html'), 'utf8');
  assert.ok(!/https?:\/\/[^\s"'<>]*(cdn|unpkg|jsdelivr|cloudflare|googleapis|gstatic)/i.test(html), 'Found CDN link');
  assert.ok(!/\bfetch\s*\(/.test(html), 'Found fetch() call in offline workbench');

  const match = html.match(/<script type="module">([\s\S]*?)<\/script>/);
  assert.ok(match, 'Missing inline <script type="module">');
  const tmpScript = path.join(os.tmpdir(), `nginxguard-inline-${Date.now()}.mjs`);
  try {
    fs.writeFileSync(tmpScript, match[1], 'utf8');
    execFileSync(process.execPath, ['--check', tmpScript]);
  } finally {
    if (fs.existsSync(tmpScript)) fs.unlinkSync(tmpScript);
  }
});
