#!/usr/bin/env node
/**
 * NginxGuard CLI — Zero-dependency offline Nginx security, reverse-proxy & performance auditor.
 * Usage:
 *   nginxguard audit <nginx.conf> [--json] [--md] [--fail-on critical|high|medium|low|info|none]
 *   nginxguard demo [--json] [--md] [--fail-on ...]
 */

import fs from 'node:fs';
import path from 'node:path';
import { auditNginxConfig, formatMarkdownReport, shouldFailGate } from '../src/analyzer.mjs';
import { PRESETS } from '../src/remediation.mjs';

function printHelp() {
  console.log(`NginxGuard v1.0.0 — Zero-dependency Nginx Config Security & Performance Auditor (NGX001-NGX018)

Usage:
  nginxguard audit <file> [--json] [--md] [--fail-on critical|high|medium|low|info|none]
  nginxguard demo [--preset <key>] [--json] [--md] [--fail-on <severity>]
  nginxguard --help

Presets for demo:
  ${Object.keys(PRESETS).join(', ')}

Exit codes:
  0  Audit passed (or no --fail-on threshold exceeded)
  1  Usage / file read error
  2  Audit failed --fail-on severity gate`);
}

function parseArgs(argv) {
  const opts = {
    command: '',
    target: '',
    preset: 'offBySlashHeaderWipeout',
    json: false,
    md: false,
    failOn: 'none',
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--md' || arg === '--markdown') {
      opts.md = true;
    } else if (arg === '--fail-on' && i + 1 < argv.length) {
      opts.failOn = argv[++i];
    } else if (arg.startsWith('--fail-on=')) {
      opts.failOn = arg.slice('--fail-on='.length);
    } else if (arg === '--preset' && i + 1 < argv.length) {
      opts.preset = argv[++i];
    } else if (arg.startsWith('--preset=')) {
      opts.preset = arg.slice('--preset='.length);
    } else if (!opts.command) {
      opts.command = arg;
    } else if (!opts.target) {
      opts.target = arg;
    }
  }
  return opts;
}

function formatTextReport(report) {
  const lines = [
    `NginxGuard Audit — ${report.fileName}`,
    `Score: ${report.score}/100 (Grade ${report.grade}) | Findings: ${report.totalFindings} ` +
      `[C:${report.counts.critical} H:${report.counts.high} M:${report.counts.medium} L:${report.counts.low} I:${report.counts.info}]`,
    '',
  ];

  if (report.findings.length === 0) {
    lines.push('PASS: Zero findings across NGX001-NGX018.');
    return lines.join('\n');
  }

  for (const f of report.findings) {
    lines.push(`[${f.severity.toUpperCase()}] ${f.id} (line ${f.line}) — ${f.title}`);
    lines.push(`  Scope:   ${f.scope}`);
    lines.push(`  Snippet: ${f.snippet}`);
    lines.push(`  Why:     ${f.explanation}`);
    lines.push(`  Fix:     ${f.fix}`);
    lines.push('');
  }

  return lines.join('\n');
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help || !opts.command) {
    printHelp();
    process.exit(opts.help ? 0 : 1);
  }

  let source = '';
  let fileName = 'nginx.conf';

  if (opts.command === 'demo') {
    const presetObj = PRESETS[opts.preset] || PRESETS.offBySlashHeaderWipeout;
    source = presetObj.content;
    fileName = `demo:${opts.preset}.conf`;
  } else if (opts.command === 'audit') {
    if (!opts.target) {
      console.error('Error: `nginxguard audit <file>` requires a file path.');
      process.exit(1);
    }
    const resolved = path.resolve(opts.target);
    if (!fs.existsSync(resolved)) {
      console.error(`Error: File not found: ${resolved}`);
      process.exit(1);
    }
    source = fs.readFileSync(resolved, 'utf8');
    fileName = path.basename(resolved);
  } else {
    console.error(`Error: Unknown command "${opts.command}". Run \`nginxguard --help\`.`);
    process.exit(1);
  }

  const report = auditNginxConfig(source, { fileName, failOn: opts.failOn });

  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
  } else if (opts.md) {
    console.log(formatMarkdownReport(report));
  } else {
    console.log(formatTextReport(report));
  }

  if (shouldFailGate(report, opts.failOn)) {
    process.exit(2);
  }
  process.exit(0);
}

main();
