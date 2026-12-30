#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
} from './_syzygyLicenseClient.mjs';
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson = __syzArgv.includes('--json') || __syzArgv.includes('--sarif') || __syzArgv.includes('--cbom') || __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif') || a.startsWith('--format=cbom'));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      __syzEmitCta({ pkgSlug: 'airs-mcp-firewall', starterSkuId: 'syz-airs-agent-starter-mo', cliffSlug: 'cnsa2-cra-nis2-jan1', quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === 'number' ? code : 0 });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/airs-mcp-firewall v1.1.0 — Production Zero-Dependency CLI
 * Subcommands: inspect, scan-mcp, serve, selftest
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  FIREWALL_VERSION,
  formatCycloneDx16,
  formatSarif210,
  inspectMcpMessage,
  scanMcpTarget,
  startAirsFirewallServer,
} from '../src/index.mjs';

function parseCli(argv) {
  const args = argv.slice(2);
  const opts = {
    command: null,
    positional: [],
    text: null,
    file: null,
    out: null,
    format: 'text',
    mode: process.env.AIRS_MODE || 'ENFORCE',
    port: Number(process.env.PORT || 8088),
    host: '0.0.0.0',
    quiet: false,
    help: false,
    version: false,
  };

  const readVal = (flag, i) => {
    if (args[i].includes('=')) return { val: args[i].slice(args[i].indexOf('=') + 1), next: i };
    if (i + 1 >= args.length || args[i + 1].startsWith('--')) {
      throw new Error(`Missing value for ${flag}`);
    }
    return { val: args[i + 1], next: i + 1 };
  };

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '-h' || a === '--help') opts.help = true;
    else if (a === '-v' || a === '--version') opts.version = true;
    else if (a === '-q' || a === '--quiet') opts.quiet = true;
    else if (a === '--json') opts.format = 'json';
    else if (a === '--sarif') opts.format = 'sarif';
    else if (a === '--cbom') opts.format = 'cbom';
    else if (a === '--format' || a.startsWith('--format=')) {
      const r = readVal('--format', i);
      opts.format = r.val.toLowerCase();
      i = r.next;
    } else if (a === '--text' || a.startsWith('--text=')) {
      const r = readVal('--text', i);
      opts.text = r.val;
      i = r.next;
    } else if (a === '--file' || a.startsWith('--file=')) {
      const r = readVal('--file', i);
      opts.file = r.val;
      i = r.next;
    } else if (a === '--out' || a === '-o' || a.startsWith('--out=')) {
      const r = readVal('--out', i);
      opts.out = r.val;
      i = r.next;
    } else if (a === '--mode' || a.startsWith('--mode=')) {
      const r = readVal('--mode', i);
      opts.mode = r.val.toUpperCase();
      i = r.next;
    } else if (a === '--port' || a.startsWith('--port=')) {
      const r = readVal('--port', i);
      opts.port = Number(r.val);
      i = r.next;
    } else if (a === '--host' || a.startsWith('--host=')) {
      const r = readVal('--host', i);
      opts.host = r.val;
      i = r.next;
    } else if (a === '--license' || a.startsWith('--license=') || a === '--crl' || a.startsWith('--crl=')) {
      if (!a.includes('=')) i += 1;
    } else if (!a.startsWith('-')) {
      if (!opts.command) opts.command = a;
      else opts.positional.push(a);
    } else {
      throw new Error(`Unknown option: ${a}`);
    }
  }
  return opts;
}

function printHelp() {
  console.log(`@syzygy-pqc/airs-mcp-firewall v${FIREWALL_VERSION} — Zero-Dependency AI Runtime & MCP Firewall

Usage:
  syzygy-airs-firewall inspect [--text "<payload>" | --file <path>] [--mode ENFORCE|AUDIT] [--json|--sarif|--cbom]
  syzygy-airs-firewall scan-mcp <file-or-dir> [--sarif|--cbom|--json] [--out <file>] [--mode ENFORCE|AUDIT]
  syzygy-airs-firewall serve [--port 8088] [--host 0.0.0.0] [--mode ENFORCE|AUDIT]
  syzygy-airs-firewall selftest [--json]

Options:
  --format <text|json|sarif|cbom>   Output format (aliases: --json, --sarif, --cbom)
  -o, --out <file>                  Write structured output to file
  --mode <ENFORCE|AUDIT>            Inspection policy mode (default: env AIRS_MODE or ENFORCE)
  --license <path|base64>           Optional offline ML-DSA-87 .syzygy-lic.json certificate
  --crl <path>                      Optional signed revocation list JSON
  -q, --quiet                       Suppress non-essential stderr banners
  -v, --version                     Print version
  -h, --help                        Show help

Exit codes:
  0  Clean / passed verification
  2  Prompt-injection, MCP tool-poisoning, or rug-pull threats detected
  1  Invalid arguments or runtime error`);
}

function emitOutput(data, opts) {
  const text = typeof data === 'string' ? data : `${JSON.stringify(data, null, 2)}\n`;
  if (opts.out) {
    fs.mkdirSync(path.dirname(path.resolve(opts.out)), { recursive: true });
    fs.writeFileSync(opts.out, text, 'utf8');
  } else {
    process.stdout.write(text);
  }
}

async function main() {
  const opts = parseCli(process.argv);
  if (opts.version) {
    console.log(`@syzygy-pqc/airs-mcp-firewall v${FIREWALL_VERSION}`);
    process.exit(0);
  }
  if (opts.help || !opts.command) {
    printHelp();
    process.exit(0);
  }

  if (opts.command === 'serve') {
    startAirsFirewallServer({ port: opts.port, host: opts.host, mode: opts.mode });
    return;
  }

  if (opts.command === 'selftest') {
    const { runBenchmark } = await import('./benchmark.mjs');
    const report = runBenchmark({ silent: opts.format === 'json' });
    if (opts.format === 'json') emitOutput(report, opts);
    process.exit(report.passed ? 0 : 1);
  }

  if (opts.command === 'inspect') {
    let raw = opts.text;
    let sourceLabel = 'inline';
    if (raw === null && opts.file) {
      const fp = path.resolve(opts.file);
      if (!fs.existsSync(fp)) throw new Error(`File not found: ${fp}`);
      raw = fs.readFileSync(fp, 'utf8');
      sourceLabel = path.relative(process.cwd(), fp).replace(/\\/g, '/');
    } else if (raw === null && opts.positional[0]) {
      raw = opts.positional[0];
    } else if (raw === null) {
      raw = fs.readFileSync(0, 'utf8');
      sourceLabel = 'stdin';
    }
    let parsed = raw;
    try {
      parsed = JSON.parse(raw);
    } catch {
      // inspect raw text
    }
    const res = inspectMcpMessage(parsed, { mode: opts.mode });
    const scanWrap = {
      firewallVersion: FIREWALL_VERSION,
      scannedFiles: 1,
      totalThreats: res.threats.length,
      totalDlpFindings: res.dlp.findingCount,
      passed: res.threats.length === 0,
      results: [{ file: sourceLabel, ...res }],
    };
    if (opts.format === 'sarif') emitOutput(formatSarif210(scanWrap), opts);
    else if (opts.format === 'cbom') emitOutput(formatCycloneDx16(scanWrap), opts);
    else if (opts.format === 'json') emitOutput(res, opts);
    else {
      emitOutput(
        `[SYZYGY AIRS v${FIREWALL_VERSION}] action=${res.action} mode=${res.mode} threats=${res.threats.length} dlp=${res.dlp.findingCount} latency=${res.latencyMs}ms\n`,
        opts,
      );
    }
    process.exit(res.threats.length > 0 ? 2 : 0);
  }

  if (opts.command === 'scan-mcp') {
    const target = opts.positional[0] || opts.file || '.';
    const scanReport = scanMcpTarget(target, { mode: opts.mode });
    if (opts.format === 'sarif') emitOutput(formatSarif210(scanReport), opts);
    else if (opts.format === 'cbom') emitOutput(formatCycloneDx16(scanReport), opts);
    else if (opts.format === 'json') emitOutput(scanReport, opts);
    else {
      emitOutput(
        `[SYZYGY AIRS v${FIREWALL_VERSION}] scan-mcp target=${target} files=${scanReport.scannedFiles} threats=${scanReport.totalThreats} dlp=${scanReport.totalDlpFindings} verdict=${scanReport.passed ? 'PASS' : 'FAIL'}\n`,
        opts,
      );
    }
    process.exit(scanReport.passed ? 0 : 2);
  }

  throw new Error(`Unknown command '${opts.command}'. Run --help for usage.`);
}

main().catch((err) => {
  console.error(`[SYZYGY AIRS ERROR] ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
