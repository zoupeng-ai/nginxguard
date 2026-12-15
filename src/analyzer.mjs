/**
 * NginxGuard — Static Nginx Security, Reverse-Proxy & Performance Auditor
 * Implements 18 real production rules (NGX001-NGX018) with exact 1-based line numbers,
 * 0-100 risk scoring (Grade A+ to F), Markdown PR reports, and CI fail-on gating.
 * Pure ESM, zero runtime dependencies, zero Node-only imports (runs identically in Node 20+ & browsers).
 */

import { parseNginxConfig, walkNginxAst } from './parser.mjs';

export const SEVERITY_ORDER = Object.freeze(['critical', 'high', 'medium', 'low', 'info']);

const SEVERITY_RANK = Object.freeze({
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
});

const SEVERITY_WEIGHT = Object.freeze({
  critical: 25,
  high: 12,
  medium: 6,
  low: 3,
  info: 1,
});

const SECURITY_HEADER_NAMES = Object.freeze([
  'strict-transport-security',
  'content-security-policy',
  'x-content-type-options',
  'x-frame-options',
  'referrer-policy',
  'permissions-policy',
]);

const CORE_HTTPS_HEADERS = Object.freeze([
  'Strict-Transport-Security',
  'X-Content-Type-Options',
  'Referrer-Policy',
]);

export const RULE_CATALOG = Object.freeze([
  { id: 'NGX001', severity: 'critical', category: 'Path Traversal', title: 'Off-by-Slash alias Path Traversal' },
  { id: 'NGX002', severity: 'high', category: 'Header Security', title: 'add_header Inheritance Silent Wipeout' },
  { id: 'NGX003', severity: 'critical', category: 'Injection', title: '$uri / $document_uri CRLF Header Injection' },
  { id: 'NGX004', severity: 'critical', category: 'SSRF', title: 'Dynamic proxy_pass SSRF / Open Proxy' },
  { id: 'NGX005', severity: 'high', category: 'Path Normalization', title: 'merge_slashes off Path Bypass' },
  { id: 'NGX006', severity: 'critical', category: 'TLS / Crypto', title: 'Insecure TLS Protocols or Weak Ciphers' },
  { id: 'NGX007', severity: 'medium', category: 'Info Disclosure', title: 'server_tokens Enabled or Missing' },
  { id: 'NGX008', severity: 'high', category: 'Info Disclosure', title: 'autoindex Directory Listing Enabled' },
  { id: 'NGX009', severity: 'high', category: 'Secret Exposure', title: 'Missing Hidden Dotfile Deny Rule (.git / .env)' },
  { id: 'NGX010', severity: 'medium', category: 'DoS Resilience', title: 'Missing Rate Limiting (limit_req)' },
  { id: 'NGX011', severity: 'high', category: 'DoS Resilience', title: 'Unbounded Request Body or Missing Slowloris Timeouts' },
  { id: 'NGX012', severity: 'critical', category: 'CORS', title: 'Reflected or Wildcard CORS with Credentials' },
  { id: 'NGX013', severity: 'critical', category: 'Filesystem', title: 'Dangerous System root or Redundant location root' },
  { id: 'NGX014', severity: 'medium', category: 'Reverse Proxy', title: 'Incomplete proxy_pass Forwarding Headers' },
  { id: 'NGX015', severity: 'high', category: 'Header Security', title: 'HTTPS Server Missing Core Security Headers' },
  { id: 'NGX016', severity: 'high', category: 'Transport Security', title: 'Plaintext HTTP Port 80 Without HTTPS Redirect' },
  { id: 'NGX017', severity: 'high', category: 'Metrics Exposure', title: 'Unrestricted stub_status Metrics Endpoint' },
  { id: 'NGX018', severity: 'info', category: 'Hardening & Perf', title: 'Missing gzip Compression or X-Powered-By Stripping' },
]);

function directDirectives(block, name) {
  if (!block || !Array.isArray(block.children)) return [];
  return block.children.filter((c) => c.type === 'directive' && c.name === name);
}

function directBlocks(block, name) {
  if (!block || !Array.isArray(block.children)) return [];
  return block.children.filter((c) => c.type === 'block' && c.name === name);
}

function extractAddHeaders(block) {
  return directDirectives(block, 'add_header')
    .map((d) => ({
      node: d,
      headerName: String(d.args[0] || ''),
      headerLower: String(d.args[0] || '').toLowerCase(),
      headerValue: String(d.args[1] || ''),
      flags: d.args.slice(2).map((a) => a.toLowerCase()),
    }))
    .filter((h) => h.headerName.length > 0);
}

function isRedirectOnlyServer(serverBlock) {
  const returns = directDirectives(serverBlock, 'return');
  const rewrites = directDirectives(serverBlock, 'rewrite');
  const locs = directBlocks(serverBlock, 'location');
  const hasHttpsReturn = returns.some((d) => {
    const code = d.args[0] || '';
    const target = d.args.slice(1).join(' ');
    return /^(301|302|307|308)$/.test(code) && /https:\/\//i.test(target);
  });
  const hasHttpsRewrite = rewrites.some((d) => /https:\/\//i.test(d.rawArgs));
  if ((hasHttpsReturn || hasHttpsRewrite) && locs.length === 0) {
    return true;
  }
  return false;
}

function isHttpsServer(serverBlock) {
  const listens = directDirectives(serverBlock, 'listen');
  if (
    listens.some((d) => {
      const joined = d.rawArgs.toLowerCase();
      return /\bssl\b/.test(joined) || /(?:^|[:\s])443(?:\b|$)/.test(joined);
    })
  ) {
    return true;
  }
  return (
    directDirectives(serverBlock, 'ssl_certificate').length > 0 ||
    directDirectives(serverBlock, 'ssl_protocols').length > 0
  );
}

function isPort80PlaintextServer(serverBlock) {
  const listens = directDirectives(serverBlock, 'listen');
  for (const d of listens) {
    const joined = d.rawArgs.toLowerCase();
    const is80 = /(?:^|[\s:\]])80(?:\b|$)/.test(joined) && !/(?:^|[\s:\]])80\d+/.test(joined);
    if (is80 && !/\bssl\b/.test(joined)) {
      return d;
    }
  }
  return null;
}

function serverRedirectsToHttps(serverBlock) {
  const checkDirectives = (blk) => {
    const returns = directDirectives(blk, 'return');
    if (
      returns.some((d) => {
        const code = d.args[0] || '';
        const target = d.args.slice(1).join(' ');
        return /^(301|307|308)$/.test(code) && /https:\/\//i.test(target);
      })
    ) {
      return true;
    }
    const rewrites = directDirectives(blk, 'rewrite');
    if (rewrites.some((d) => /https:\/\//i.test(d.rawArgs) && /\b(permanent|redirect)\b/i.test(d.rawArgs))) {
      return true;
    }
    return false;
  };
  if (checkDirectives(serverBlock)) return true;
  for (const loc of directBlocks(serverBlock, 'location')) {
    if ((loc.rawArgs === '/' || loc.rawArgs === '^~ /') && checkDirectives(loc)) {
      return true;
    }
  }
  return false;
}

function hasDotfileDenyLocation(serverBlock) {
  let found = false;
  walkNginxAst(serverBlock, (node) => {
    if (found || node.type !== 'block' || node.name !== 'location') return;
    const raw = node.rawArgs || '';
    const matchesDotfile =
      /\/\\\./.test(raw) ||
      /\\\.\(git|env|ht/i.test(raw) ||
      /\/\.(git|env|ht)/i.test(raw) ||
      /\\\.ht/.test(raw);
    if (!matchesDotfile) return;
    const denies = directDirectives(node, 'deny').some((d) => (d.args[0] || '').toLowerCase() === 'all');
    const blocksWithReturn = directDirectives(node, 'return').some((d) => /^(403|404|444)$/.test(d.args[0] || ''));
    if (denies || blocksWithReturn) {
      found = true;
    }
  });
  return found;
}

function computeGrade(score) {
  if (score >= 95) return 'A+';
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 60) return 'D';
  return 'F';
}

export function shouldFailGate(report, failOn = 'none') {
  const mode = String(failOn || 'none').toLowerCase();
  if (!mode || mode === 'none') return false;
  const threshold = SEVERITY_RANK[mode];
  if (threshold === undefined) return false;
  return (report.findings || []).some((f) => (SEVERITY_RANK[f.severity] ?? -1) >= threshold);
}

/**
 * Audit an Nginx configuration string against NGX001-NGX018.
 */
export function auditNginxConfig(source, options = {}) {
  const fileName = options.fileName || 'nginx.conf';
  const ast = parseNginxConfig(source);
  const findings = [];
  const seenKeys = new Set();

  function addFinding(finding) {
    const key = `${finding.id}:${finding.line}:${finding.snippet || ''}`;
    if (seenKeys.has(key)) return;
    seenKeys.add(key);
    findings.push(finding);
  }

  let hasServerTokensOff = false;
  let hasRateLimit = false;
  let hasBodyTimeout = false;
  let hasHeaderTimeout = false;
  let hasGzipOn = false;
  let hasAnyHttpOrServer = false;
  let firstHttpOrServerLine = 1;
  const servers = [];
  const proxyPassContexts = [];

  walkNginxAst(ast, (node, ancestors) => {
    if (node.type === 'block' && (node.name === 'http' || node.name === 'server')) {
      if (!hasAnyHttpOrServer) {
        hasAnyHttpOrServer = true;
        firstHttpOrServerLine = node.line;
      }
      if (node.name === 'server') {
        servers.push({ node, ancestors });
      }
    }

    if (node.type === 'directive') {
      if (node.name === 'server_tokens') {
        const val = (node.args[0] || '').toLowerCase();
        if (val === 'off') hasServerTokensOff = true;
        if (val === 'on') {
          addFinding({
            id: 'NGX007',
            severity: 'medium',
            category: 'Info Disclosure',
            title: 'server_tokens Enabled',
            line: node.line,
            scope: node.scopePath.join(' > '),
            snippet: `server_tokens ${node.rawArgs};`,
            explanation: 'Exposing exact Nginx version numbers in Server headers and error pages helps attackers match CVE exploits.',
            fix: 'Set `server_tokens off;` in the `http` block.',
          });
        }
      }

      if (node.name === 'limit_req_zone' || node.name === 'limit_req') {
        hasRateLimit = true;
      }
      if (node.name === 'client_body_timeout') hasBodyTimeout = true;
      if (node.name === 'client_header_timeout') hasHeaderTimeout = true;
      if (node.name === 'gzip' && (node.args[0] || '').toLowerCase() === 'on') {
        hasGzipOn = true;
      }

      // NGX003: $uri / $document_uri CRLF Header Injection
      if (node.name === 'return' || node.name === 'rewrite' || node.name === 'add_header') {
        if (/\$(?:\{)?(?:uri|document_uri)(?:\})?(?![a-zA-Z0-9_])/.test(node.rawArgs)) {
          addFinding({
            id: 'NGX003',
            severity: 'critical',
            category: 'Injection',
            title: '$uri / $document_uri CRLF Header Injection',
            line: node.line,
            scope: node.scopePath.join(' > '),
            snippet: `${node.rawName} ${node.rawArgs};`,
            explanation: 'Nginx URL-decodes `$uri` and `$document_uri`, allowing `%0d%0a` sequences to inject arbitrary HTTP headers or split responses.',
            fix: 'Replace `$uri` / `$document_uri` with raw `$request_uri` (e.g., `return 301 https://$host$request_uri;`).',
          });
        }
      }

      // NGX004: Dynamic proxy_pass SSRF / Open Proxy
      if (node.name === 'proxy_pass') {
        proxyPassContexts.push({ node, ancestors });
        const target = node.args[0] || '';
        const dynamicHostMatch =
          /^https?:\/\/[^/]*\$(?:arg_[a-zA-Z0-9_]+|http_[a-zA-Z0-9_]+|args|query_string|uri|document_uri|request_uri|cookie_[a-zA-Z0-9_]+|\d+)/i.test(
            target
          ) ||
          /^\$scheme:\/\/[^/]*\$(?:arg_|http_|args|uri|\d+)/i.test(target) ||
          /^\$(?:arg_[a-zA-Z0-9_]+|http_[a-zA-Z0-9_]+)/i.test(target);
        if (dynamicHostMatch) {
          addFinding({
            id: 'NGX004',
            severity: 'critical',
            category: 'SSRF',
            title: 'Dynamic proxy_pass SSRF / Open Proxy',
            line: node.line,
            scope: node.scopePath.join(' > '),
            snippet: `proxy_pass ${node.rawArgs};`,
            explanation: 'Interpolating user-controlled request variables into `proxy_pass` lets attackers pivot to cloud metadata (169.254.169.254) or internal services.',
            fix: 'Route `proxy_pass` strictly to a static `upstream` block or hardcoded internal address (e.g., `proxy_pass http://127.0.0.1:8080;`).',
          });
        }
      }

      // NGX005: merge_slashes off;
      if (node.name === 'merge_slashes' && (node.args[0] || '').toLowerCase() === 'off') {
        addFinding({
          id: 'NGX005',
          severity: 'high',
          category: 'Path Normalization',
          title: 'merge_slashes off Path Bypass',
          line: node.line,
          scope: node.scopePath.join(' > '),
          snippet: `merge_slashes ${node.rawArgs};`,
          explanation: 'Disabling slash collapsing allows attackers to bypass prefix-based `location` restrictions or exploit local file inclusion via double slashes (`//`).',
          fix: 'Remove `merge_slashes off;` or explicitly set `merge_slashes on;`.',
        });
      }

      // NGX006: Insecure TLS Protocols or Weak Ciphers
      if (node.name === 'ssl_protocols') {
        const weakProtos = node.args.filter((a) => /^(SSLv2|SSLv3|TLSv1|TLSv1\.1)$/i.test(a));
        if (weakProtos.length > 0) {
          addFinding({
            id: 'NGX006',
            severity: 'critical',
            category: 'TLS / Crypto',
            title: 'Insecure TLS Protocols Enabled',
            line: node.line,
            scope: node.scopePath.join(' > '),
            snippet: `ssl_protocols ${node.rawArgs};`,
            explanation: `Deprecated protocols (${weakProtos.join(', ')}) are vulnerable to POODLE, BEAST, and downgrade attacks.`,
            fix: 'Restrict to modern TLS only: `ssl_protocols TLSv1.2 TLSv1.3;`.',
          });
        }
      }
      if (node.name === 'ssl_ciphers') {
        const tokens = node.rawArgs.split(/[:\s,]+/).filter(Boolean);
        const weakCiphers = tokens.filter((tok) => {
          if (tok.startsWith('!') || tok.startsWith('-')) return false;
          return /(^|[-_+])(RC4|MD5|3DES|DES|EXPORT|EXP|NULL|aNULL|eNULL|ADH|AECDH)($|[-_+])/i.test(tok);
        });
        if (weakCiphers.length > 0) {
          addFinding({
            id: 'NGX006',
            severity: 'critical',
            category: 'TLS / Crypto',
            title: 'Weak TLS Cipher Suite Configured',
            line: node.line,
            scope: node.scopePath.join(' > '),
            snippet: `ssl_ciphers ${node.rawArgs};`,
            explanation: `Weak cryptographic primitives (${weakCiphers.join(', ')}) allow passive decryption or MitM attacks.`,
            fix: 'Use Mozilla Intermediate/Modern AEAD ciphers (ECDHE-ECDSA/RSA with AES-GCM or CHACHA20-POLY1305).',
          });
        }
      }

      // NGX008: autoindex on;
      if (node.name === 'autoindex' && (node.args[0] || '').toLowerCase() === 'on') {
        addFinding({
          id: 'NGX008',
          severity: 'high',
          category: 'Info Disclosure',
          title: 'autoindex Directory Listing Enabled',
          line: node.line,
          scope: node.scopePath.join(' > '),
          snippet: `autoindex ${node.rawArgs};`,
          explanation: 'Directory indexing exposes backup archives, internal files, and source structure to any visitor.',
          fix: 'Set `autoindex off;` or remove the directive.',
        });
      }

      // NGX011 (part 1): client_max_body_size 0;
      if (node.name === 'client_max_body_size') {
        const val = (node.args[0] || '').toLowerCase();
        if (val === '0' || val === '0m' || val === '0k') {
          addFinding({
            id: 'NGX011',
            severity: 'high',
            category: 'DoS Resilience',
            title: 'Unbounded client_max_body_size (0)',
            line: node.line,
            scope: node.scopePath.join(' > '),
            snippet: `client_max_body_size ${node.rawArgs};`,
            explanation: 'Setting `client_max_body_size 0;` disables body size checks, exposing disk/RAM exhaustion DoS.',
            fix: 'Set an explicit cap such as `client_max_body_size 10m;` along with `client_body_timeout 12s;` and `client_header_timeout 12s;`.',
          });
        }
      }

      // NGX013: Dangerous system root OR redundant root inside location
      if (node.name === 'root') {
        const rootPath = (node.args[0] || '').trim();
        const normalized = rootPath.replace(/\/+$/, '') || '/';
        const dangerous =
          normalized === '/' ||
          normalized === '/etc' ||
          normalized.startsWith('/etc/') ||
          normalized === '/root' ||
          normalized === '/proc' ||
          normalized === '/sys' ||
          normalized === '/boot' ||
          normalized === '/var';
        if (dangerous) {
          addFinding({
            id: 'NGX013',
            severity: 'critical',
            category: 'Filesystem',
            title: `Dangerous System root Directory (${rootPath})`,
            line: node.line,
            scope: node.scopePath.join(' > '),
            snippet: `root ${node.rawArgs};`,
            explanation: `Setting \`root ${rootPath};\` exposes sensitive OS files (such as /etc/passwd or /etc/nginx) over HTTP.`,
            fix: 'Scope `root` strictly to a dedicated application directory such as `/var/www/app/public`.',
          });
        } else {
          const parentBlock = ancestors[ancestors.length - 1];
          const enclosingServer = [...ancestors].reverse().find((a) => a.type === 'block' && a.name === 'server');
          if (parentBlock && parentBlock.name === 'location' && enclosingServer) {
            const serverHasRoot = directDirectives(enclosingServer, 'root').length > 0;
            if (serverHasRoot) {
              addFinding({
                id: 'NGX013',
                severity: 'medium',
                category: 'Filesystem',
                title: 'Redundant root Directive Inside location Block',
                line: node.line,
                scope: node.scopePath.join(' > '),
                snippet: `root ${node.rawArgs};`,
                explanation: 'Redefining `root` inside `location` when `server` already defines `root` is a common Nginx pitfall that causes unexpected file path resolution.',
                fix: 'Define `root` once at the `server` level, or use a matched trailing-slash `alias` only where path remapping is strictly required.',
              });
            }
          }
        }
      }

      // NGX017: Public stub_status without allow/deny restriction
      if (node.name === 'stub_status') {
        const val = (node.args[0] || '').toLowerCase();
        if (val !== 'off') {
          const parentBlock = ancestors[ancestors.length - 1];
          const hasDenyAll = directDirectives(parentBlock, 'deny').some(
            (d) => (d.args[0] || '').toLowerCase() === 'all'
          );
          const hasInternal = directDirectives(parentBlock, 'internal').length > 0;
          if (!hasDenyAll && !hasInternal) {
            addFinding({
              id: 'NGX017',
              severity: 'high',
              category: 'Metrics Exposure',
              title: 'Unrestricted stub_status Metrics Endpoint',
              line: node.line,
              scope: node.scopePath.join(' > '),
              snippet: `stub_status${node.rawArgs ? ' ' + node.rawArgs : ''};`,
              explanation: 'Exposing `stub_status` publicly leaks live connection counts, request rates, and server load metrics.',
              fix: 'Restrict access inside the location block: `allow 127.0.0.1; deny all;`.',
            });
          }
        }
      }
    }

    // Block-level rules
    if (node.type === 'block') {
      // NGX001: Off-by-Slash alias path traversal
      if (node.name === 'location') {
        const locArgs = node.args || [];
        let modifier = '';
        let pattern = '';
        if (locArgs.length === 1) {
          pattern = locArgs[0];
        } else if (locArgs.length >= 2) {
          modifier = locArgs[0];
          pattern = locArgs[1];
        }
        const isPrefixLoc = modifier === '' || modifier === '^~';
        if (isPrefixLoc && pattern.startsWith('/') && !pattern.endsWith('/')) {
          for (const aliasDir of directDirectives(node, 'alias')) {
            const aliasPath = aliasDir.args[0] || '';
            if (aliasPath.endsWith('/')) {
              addFinding({
                id: 'NGX001',
                severity: 'critical',
                category: 'Path Traversal',
                title: 'Off-by-Slash alias Path Traversal',
                line: aliasDir.line,
                scope: aliasDir.scopePath.join(' > '),
                snippet: `location ${node.rawArgs} { alias ${aliasPath}; }`,
                explanation: `Location prefix \`${pattern}\` lacks a trailing slash while \`alias ${aliasPath}\` ends with \`/\`. Requests like \`${pattern}../.env\` traverse one directory above \`${aliasPath}\`!`,
                fix: `Add a matching trailing slash to the location prefix: \`location ${pattern}/ { alias ${aliasPath}; }\`.`,
              });
            }
          }
        }
      }

      // NGX002: add_header inheritance silent wipeout
      const childHeaders = extractAddHeaders(node);
      if (childHeaders.length > 0 && (node.name === 'location' || node.name === 'if' || node.name === 'server')) {
        const inheritedSecHeaders = new Map();
        for (const anc of ancestors) {
          if (anc.type !== 'block') continue;
          const ancHeaders = extractAddHeaders(anc);
          if (ancHeaders.length > 0) {
            // In Nginx, any block with add_header replaces its parent's add_header set
            inheritedSecHeaders.clear();
            for (const h of ancHeaders) {
              if (SECURITY_HEADER_NAMES.includes(h.headerLower)) {
                inheritedSecHeaders.set(h.headerLower, h.headerName);
              }
            }
          }
        }
        if (inheritedSecHeaders.size > 0) {
          const childLowerSet = new Set(childHeaders.map((h) => h.headerLower));
          const wiped = [...inheritedSecHeaders.entries()]
            .filter(([lower]) => !childLowerSet.has(lower))
            .map(([, origName]) => origName);
          if (wiped.length > 0) {
            addFinding({
              id: 'NGX002',
              severity: 'high',
              category: 'Header Security',
              title: 'add_header Inheritance Silent Wipeout',
              line: childHeaders[0].node.line,
              scope: childHeaders[0].node.scopePath.join(' > '),
              snippet: `add_header ${childHeaders[0].node.rawArgs};`,
              explanation: `Calling \`add_header\` in \`${node.name} ${node.rawArgs}\` silently drops ALL parent security headers (${wiped.join(', ')}) because Nginx does not merge \`add_header\` across scopes.`,
              fix: `Repeat parent security headers (${wiped.join(', ')}) inside this block or include a shared \`security_headers.conf\` snippet.`,
            });
          }
        }
      }

      // NGX012: Reflected or wildcard CORS with credentials=true
      if (childHeaders.length > 0) {
        const acao = childHeaders.find((h) => h.headerLower === 'access-control-allow-origin');
        const acac = childHeaders.find((h) => h.headerLower === 'access-control-allow-credentials');
        if (acao && acac) {
          const originVal = acao.headerValue.trim();
          const credVal = acac.headerValue.trim().toLowerCase();
          if (credVal === 'true' && (originVal === '*' || /\$http_origin/i.test(originVal))) {
            addFinding({
              id: 'NGX012',
              severity: 'critical',
              category: 'CORS',
              title: 'Reflected or Wildcard CORS with Credentials',
              line: acao.node.line,
              scope: acao.node.scopePath.join(' > '),
              snippet: `add_header Access-Control-Allow-Origin ${originVal}; add_header Access-Control-Allow-Credentials true;`,
              explanation: 'Reflecting `$http_origin` or using `*` alongside `Access-Control-Allow-Credentials: true` lets any malicious origin read authenticated responses.',
              fix: 'Validate `$http_origin` against a strict allowlist `map` before emitting `Access-Control-Allow-Origin`.',
            });
          }
        }
      }
    }
  });

  // Global / cross-scope checks when config has http/server blocks
  if (hasAnyHttpOrServer) {
    // NGX007: Missing server_tokens off;
    const alreadyFlaggedServerTokensOn = findings.some((f) => f.id === 'NGX007');
    if (!hasServerTokensOff && !alreadyFlaggedServerTokensOn) {
      addFinding({
        id: 'NGX007',
        severity: 'medium',
        category: 'Info Disclosure',
        title: 'Missing server_tokens off Directive',
        line: firstHttpOrServerLine,
        scope: 'http',
        snippet: 'server_tokens off; # missing',
        explanation: 'Nginx defaults to `server_tokens on;`, broadcasting its exact version in HTTP responses.',
        fix: 'Add `server_tokens off;` inside the `http` block.',
      });
    }

    // NGX010: Missing rate limiting
    if (!hasRateLimit) {
      addFinding({
        id: 'NGX010',
        severity: 'medium',
        category: 'DoS Resilience',
        title: 'Missing Rate Limiting (limit_req_zone / limit_req)',
        line: firstHttpOrServerLine,
        scope: 'http',
        snippet: 'limit_req_zone / limit_req # missing',
        explanation: 'Without request rate limiting, login and API endpoints are exposed to brute-force and Layer-7 flood attacks.',
        fix: 'Define `limit_req_zone $binary_remote_addr zone=api_limit:10m rate=20r/s;` in `http` and apply `limit_req zone=api_limit burst=40 nodelay;` on sensitive locations.',
      });
    }

    // NGX011 (part 2): Missing Slowloris timeouts
    if (!hasBodyTimeout || !hasHeaderTimeout) {
      const missingTimeouts = [];
      if (!hasBodyTimeout) missingTimeouts.push('client_body_timeout');
      if (!hasHeaderTimeout) missingTimeouts.push('client_header_timeout');
      addFinding({
        id: 'NGX011',
        severity: 'high',
        category: 'DoS Resilience',
        title: `Missing Slowloris Timeout Directives (${missingTimeouts.join(', ')})`,
        line: firstHttpOrServerLine,
        scope: 'http',
        snippet: `${missingTimeouts.join(' & ')} # missing`,
        explanation: 'Nginx defaults to 60s body/header timeouts, allowing low-bandwidth Slowloris clients to hold worker connections open.',
        fix: 'Set `client_body_timeout 12s;` and `client_header_timeout 12s;` in the `http` block.',
      });
    }

    // NGX018 (part 1): Missing gzip on;
    if (!hasGzipOn) {
      addFinding({
        id: 'NGX018',
        severity: 'info',
        category: 'Hardening & Perf',
        title: 'Missing gzip Compression',
        line: firstHttpOrServerLine,
        scope: 'http',
        snippet: 'gzip on; # missing',
        explanation: 'Enabling `gzip on;` reduces JSON/HTML/JS payload transfer sizes and improves latency.',
        fix: 'Enable `gzip on;` with explicit `gzip_types` in the `http` block.',
      });
    }
  }

  // Per-server checks: NGX009, NGX015, NGX016
  for (const { node: serverBlock, ancestors } of servers) {
    const redirectOnly = isRedirectOnlyServer(serverBlock);

    // NGX016: Plaintext HTTP port 80 without HTTPS redirect
    const port80Directive = isPort80PlaintextServer(serverBlock);
    if (port80Directive && !serverRedirectsToHttps(serverBlock)) {
      addFinding({
        id: 'NGX016',
        severity: 'high',
        category: 'Transport Security',
        title: 'Plaintext HTTP Port 80 Server Without HTTPS Redirect',
        line: port80Directive.line,
        scope: port80Directive.scopePath.join(' > '),
        snippet: `listen ${port80Directive.rawArgs};`,
        explanation: 'Serving application traffic directly on port 80 exposes session cookies and credentials to network interception.',
        fix: 'Redirect all port 80 traffic to HTTPS with `return 301 https://$host$request_uri;`.',
      });
    }

    // NGX009: Missing hidden dotfile deny rule (.git/.env/.ht*)
    if (!redirectOnly && !hasDotfileDenyLocation(serverBlock)) {
      addFinding({
        id: 'NGX009',
        severity: 'high',
        category: 'Secret Exposure',
        title: 'Missing Hidden Dotfile Deny Rule (.git / .env)',
        line: serverBlock.line,
        scope: serverBlock.scopePath.join(' > '),
        snippet: 'location ~ /\\.(?!well-known) { deny all; } # missing',
        explanation: 'Without an explicit dotfile deny rule, accidental deployment of `.git/`, `.env`, or `.htaccess` files exposes source code and secrets.',
        fix: 'Add `location ~ /\\.(?!well-known) { deny all; }` to every serving `server` block.',
      });
    }

    // NGX015: HTTPS server missing core security headers
    if (isHttpsServer(serverBlock)) {
      const effectiveHeaders = new Set();
      for (const anc of ancestors) {
        if (anc.type === 'block') {
          const hs = extractAddHeaders(anc);
          if (hs.length > 0) {
            effectiveHeaders.clear();
            for (const h of hs) effectiveHeaders.add(h.headerLower);
          }
        }
      }
      const srvHs = extractAddHeaders(serverBlock);
      if (srvHs.length > 0) {
        effectiveHeaders.clear();
        for (const h of srvHs) effectiveHeaders.add(h.headerLower);
      }
      const missingCore = CORE_HTTPS_HEADERS.filter((h) => !effectiveHeaders.has(h.toLowerCase()));
      if (missingCore.length > 0) {
        addFinding({
          id: 'NGX015',
          severity: 'high',
          category: 'Header Security',
          title: 'HTTPS Server Missing Core Security Headers',
          line: serverBlock.line,
          scope: serverBlock.scopePath.join(' > '),
          snippet: `Missing: ${missingCore.join(', ')}`,
          explanation: `This TLS server block does not send ${missingCore.join(', ')}, weakening browser protection against downgrade, MIME-sniffing, and referrer leakage.`,
          fix: 'Add `Strict-Transport-Security`, `X-Content-Type-Options "nosniff"`, and `Referrer-Policy` with `always` in the HTTPS `server` block.',
        });
      }
    }
  }

  // Per-proxy_pass checks: NGX014 & NGX018 (proxy_hide_header X-Powered-By)
  for (const { node: proxyDir, ancestors } of proxyPassContexts) {
    const scopeChain = [...ancestors].reverse();
    const proxySetHeaders = new Set();
    let hasHttp11 = false;
    let hidesPoweredBy = false;

    for (const blk of scopeChain) {
      if (blk.type !== 'block') continue;
      for (const h of directDirectives(blk, 'proxy_set_header')) {
        if (h.args[0]) proxySetHeaders.add(h.args[0].toLowerCase());
      }
      for (const v of directDirectives(blk, 'proxy_http_version')) {
        if ((v.args[0] || '') === '1.1') hasHttp11 = true;
      }
      for (const hide of directDirectives(blk, 'proxy_hide_header')) {
        if ((hide.args[0] || '').toLowerCase() === 'x-powered-by') hidesPoweredBy = true;
      }
    }

    const missingProxy = [];
    if (!proxySetHeaders.has('host')) missingProxy.push('proxy_set_header Host $host;');
    if (!proxySetHeaders.has('x-forwarded-proto')) missingProxy.push('proxy_set_header X-Forwarded-Proto $scheme;');
    if (!hasHttp11) missingProxy.push('proxy_http_version 1.1;');

    if (missingProxy.length > 0) {
      addFinding({
        id: 'NGX014',
        severity: 'medium',
        category: 'Reverse Proxy',
        title: 'Incomplete proxy_pass Forwarding Headers',
        line: proxyDir.line,
        scope: proxyDir.scopePath.join(' > '),
        snippet: `proxy_pass ${proxyDir.rawArgs};`,
        explanation: `Missing ${missingProxy.join(' ')} breaks upstream Host routing, HTTPS scheme detection, and HTTP/1.1 keepalive connections.`,
        fix: `Add ${missingProxy.join(' ')} alongside \`proxy_pass\`.`,
      });
    }

    if (!hidesPoweredBy) {
      addFinding({
        id: 'NGX018',
        severity: 'info',
        category: 'Hardening & Perf',
        title: 'Upstream X-Powered-By Header Not Stripped',
        line: proxyDir.line,
        scope: proxyDir.scopePath.join(' > '),
        snippet: `proxy_pass ${proxyDir.rawArgs};`,
        explanation: 'Upstream frameworks (Express, PHP, ASP.NET) emit `X-Powered-By` headers revealing backend stack versions.',
        fix: 'Add `proxy_hide_header X-Powered-By;` in the reverse-proxy scope.',
      });
    }
  }

  // Deterministic ordering: highest severity first, then line number, then rule ID
  findings.sort((a, b) => {
    const rankDiff = (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
    if (rankDiff !== 0) return rankDiff;
    if (a.line !== b.line) return a.line - b.line;
    return a.id.localeCompare(b.id);
  });

  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  let penalty = 0;
  for (const f of findings) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
    penalty += SEVERITY_WEIGHT[f.severity] || 0;
  }

  const score = Math.max(0, Math.min(100, 100 - penalty));
  const grade = computeGrade(score);

  const report = {
    tool: 'NginxGuard',
    version: '1.0.0',
    fileName,
    score,
    grade,
    totalFindings: findings.length,
    counts,
    findings,
  };

  if (options.failOn) {
    report.failOn = options.failOn;
    report.gateFailed = shouldFailGate(report, options.failOn);
  }

  return report;
}

/**
 * Format an audit report as a GitHub-flavored Markdown PR comment.
 */
export function formatMarkdownReport(report) {
  const lines = [
    `## NginxGuard Audit Report — \`${report.fileName}\``,
    '',
    `**Score:** \`${report.score}/100\` (**Grade ${report.grade}**) | **Findings:** \`${report.totalFindings}\` ` +
      `(Critical: ${report.counts.critical}, High: ${report.counts.high}, Medium: ${report.counts.medium}, Low: ${report.counts.low}, Info: ${report.counts.info})`,
    '',
  ];

  if (report.findings.length === 0) {
    lines.push('No security, reverse-proxy, or hardening issues detected across rules `NGX001-NGX018`.');
    return lines.join('\n');
  }

  lines.push('| Rule | Severity | Line | Issue | Recommended Fix |');
  lines.push('| :--- | :--- | ---: | :--- | :--- |');
  for (const f of report.findings) {
    const esc = (s) => String(s || '').replace(/\|/g, '\\|').replace(/\n/g, ' ');
    lines.push(`| \`${f.id}\` | **${f.severity.toUpperCase()}** | ${f.line} | ${esc(f.title)} | ${esc(f.fix)} |`);
  }

  return lines.join('\n');
}
