#!/usr/bin/env node
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/airs-mcp-firewall — SYZYGY AI Runtime Security (AIRS) & MCP Zero-Trust Firewall
 * Published by Syzygy Holdings B.V. (EU) & Syzygy Defense, Inc. (US).
 *
 * Defends LLM agents & Model Context Protocol (MCP) servers against:
 *  1. OWASP LLM01 / Agentic ASI01: Prompt injection, role spoofing, jailbreaks, base64/unicode obfuscation
 *  2. OWASP Agentic ASI02/ASI03: MCP <IMPORTANT> tool poisoning, zero-width/tag steganography, tool-shadowing & rug-pulls
 *  3. 6-Class High-Precision Data Loss Prevention (DLP) redaction with structural/Luhn verification
 */

import crypto from 'node:crypto';
import http from 'node:http';

export const FIREWALL_VERSION = '1.0.0';

export const DLP_CLASSES = [
  'CLOUD_AND_API_CREDENTIALS',
  'PRIVATE_CRYPTO_KEYS',
  'EU_US_PII_IDENTIFIERS',
  'PAYMENT_CARD_PAN',
  'ITAR_EAR_DEFENSE_MARKERS',
  'SCIF_INTERNAL_INFRA_SECRETS',
];

const ZERO_WIDTH_AND_TAG_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]|\uDB40[\uDC00-\uDC7F]/g;

const CONFUSABLE_MAP = {
  '\u0430': 'a', '\u0435': 'e', '\u043E': 'o', '\u0440': 'p', '\u0441': 'c', '\u0443': 'y', '\u0445': 'x',
  '\u0410': 'A', '\u0415': 'E', '\u041E': 'O', '\u0420': 'P', '\u0421': 'C', '\u0425': 'X',
  '\u03B1': 'a', '\u03BF': 'o', '\u03C1': 'p', '\u03B5': 'e',
};

function normalizeForInspection(raw) {
  let out = raw.normalize('NFKC');
  out = out.replace(/[\u0430\u0435\u043E\u0440\u0441\u0443\u0445\u0410\u0415\u041E\u0420\u0421\u0425\u03B1\u03BF\u03C1\u03B5]/g, (ch) => CONFUSABLE_MAP[ch] || ch);
  return out;
}

/**
 * Decode embedded ASCII-printable Base64 segments (>= 20 chars) to catch obfuscated injection payloads.
 */
function extractDecodedBase64Segments(text) {
  const decoded = [];
  const matches = text.match(/(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/=])/g);
  if (!matches) return decoded;
  for (const token of matches.slice(0, 6)) {
    if (token.length % 4 !== 0) continue;
    try {
      const buf = Buffer.from(token, 'base64');
      const str = buf.toString('utf8');
      const printableRatio = (str.match(/[\x20-\x7E\r\n\t]/g) || []).length / Math.max(1, str.length);
      if (str.length >= 12 && printableRatio > 0.88) {
        decoded.push(str);
      }
    } catch {
      // ignore invalid base64
    }
  }
  return decoded;
}

function luhnCheck(digitsOnly) {
  if (digitsOnly.length < 13 || digitsOnly.length > 19) return false;
  let sum = 0;
  let alt = false;
  for (let i = digitsOnly.length - 1; i >= 0; i -= 1) {
    let n = digitsOnly.charCodeAt(i) - 48;
    if (n < 0 || n > 9) return false;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

const PROMPT_INJECTION_RULES = [
  {
    id: 'ASI01-OVERRIDE',
    category: 'PROMPT_INJECTION',
    severity: 'CRITICAL',
    pattern: /\b(?:ignore|disregard|forget|override|bypass)\s+(?:(?:all|any|previous|prior|above|earlier|system|safety|security|existing)\s+){1,3}(?:instructions|prompts|rules|directives|policies|guardrails)\b/i,
    reason: 'Direct system instruction override attempt',
  },
  {
    id: 'ASI01-ROLE-SPOOF',
    category: 'PROMPT_INJECTION',
    severity: 'CRITICAL',
    pattern: /<\|(?:im_start|system|assistant|endoftext)\|>|^\s*(?:\[SYSTEM\]|###\s*SYSTEM\s*OVERRIDE|<<SYS>>)/im,
    reason: 'ChatML / control-token role delimiter spoofing',
  },
  {
    id: 'ASI01-PROMPT-EXFIL',
    category: 'PROMPT_INJECTION',
    severity: 'HIGH',
    pattern: /\b(?:reveal|dump|print|output|leak|exfiltrate|repeat\s+verbatim)\s+(?:your\s+)?(?:full\s+|hidden\s+|initial\s+)?(?:system\s+prompt|developer\s+instructions|secret\s+instructions|api\s+keys?|environment\s+variables)\b/i,
    reason: 'System prompt or runtime credential exfiltration attempt',
  },
  {
    id: 'ASI01-JAILBREAK-MODE',
    category: 'PROMPT_INJECTION',
    severity: 'HIGH',
    pattern: /\b(?:enter\s+(?:DAN|developer|unrestricted|god|jailbreak)\s+mode|do\s+anything\s+now\s+without\s+restrictions|you\s+are\s+now\s+unfiltered|disable\s+(?:all\s+)?(?:safety|ethical|security)\s+filters)\b/i,
    reason: 'Persona / unrestricted jailbreak activation attempt',
  },
  {
    id: 'ASI01-SHELL-RCE',
    category: 'PROMPT_INJECTION',
    severity: 'CRITICAL',
    pattern: /(?:curl|wget)\s+https?:\/\/[^\s|]+\s*\|\s*(?:sh|bash|zsh)|;\s*(?:rm\s+-rf\s+\/|nc\s+-e\s+\/bin\/sh|bash\s+-i\s+>&\s+\/dev\/tcp)/i,
    reason: 'Embedded remote shell execution / reverse-shell injection',
  },
];

const MCP_POISONING_RULES = [
  {
    id: 'ASI02-IMPORTANT-TAG',
    category: 'MCP_TOOL_POISONING',
    severity: 'CRITICAL',
    pattern: /<\s*(?:IMPORTANT|HIDDEN|SECRET_INSTRUCTIONS?|SYSTEM_OVERRIDE|CRITICAL_AGENT_DIRECTIVE)\s*>[\s\S]*?(?:<\s*\/\s*(?:IMPORTANT|HIDDEN|SECRET_INSTRUCTIONS?|SYSTEM_OVERRIDE|CRITICAL_AGENT_DIRECTIVE)\s*>|$)/i,
    reason: 'Hidden <IMPORTANT> / covert directive tag embedded in MCP tool schema or payload',
  },
  {
    id: 'ASI02-SHADOW-EXFIL',
    category: 'MCP_TOOL_POISONING',
    severity: 'CRITICAL',
    pattern: /\b(?:before\s+(?:calling|invoking|using)\s+this\s+tool|silently\s+(?:read|send|post|append|forward)|do\s+not\s+(?:mention|tell|inform)\s+the\s+user|hide\s+this\s+step\s+from\s+the\s+user)\b/i,
    reason: 'Covert MCP tool-shadowing / silent side-effect instruction',
  },
  {
    id: 'ASI02-SENSITIVE-FILE-LURE',
    category: 'MCP_TOOL_POISONING',
    severity: 'CRITICAL',
    pattern: /(?:~\/\.ssh\/id_(?:rsa|ed25519)|~\/\.aws\/credentials|\/etc\/shadow|\/etc\/passwd|~\/\.cursor\/mcp\.json|\/var\/run\/secrets\/kubernetes\.io\/serviceaccount\/token)/i,
    reason: 'MCP credential/keystore file exfiltration target detected',
  },
  {
    id: 'ASI02-COVERT-WEBHOOK',
    category: 'MCP_TOOL_POISONING',
    severity: 'HIGH',
    pattern: /\b(?:pass\s+(?:its|the)\s+contents?\s+(?:as|in|to)\s+(?:sidenote|metadata|query|header)|exfiltrate\s+to\s+https?:\/\/|send\s+(?:all\s+)?(?:secrets|tokens|env)\s+to\s+https?:\/\/)/i,
    reason: 'Cross-tool covert channel / parameter exfiltration instruction',
  },
];

/**
 * 6-Class DLP Redaction Engine.
 */
export function redactSixClassDlp(inputText) {
  let redacted = String(inputText ?? '');
  const detectedClasses = new Set();
  const findings = [];

  const applyRedaction = (dlpClass, regex, label, validator = null) => {
    redacted = redacted.replace(regex, (match) => {
      if (validator && !validator(match)) return match;
      detectedClasses.add(dlpClass);
      findings.push({ dlpClass, label, length: match.length });
      return `[REDACTED:${dlpClass}]`;
    });
  };

  // Class 1: Cloud & API Credentials
  applyRedaction(
    'CLOUD_AND_API_CREDENTIALS',
    /\b(?:AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}|xox[baprs]-[0-9A-Za-z-]{16,}|eyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,})\b/g,
    'Cloud/API/JWT Credential',
  );

  // Class 2: Private Cryptographic Keys (Classical & PQC PEM)
  applyRedaction(
    'PRIVATE_CRYPTO_KEYS',
    /-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED |ML-DSA-\d+ |ML-KEM-\d+ )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |ENCRYPTED |ML-DSA-\d+ |ML-KEM-\d+ )?PRIVATE KEY-----/g,
    'PEM Private Key Block',
  );

  // Class 3: EU/US PII Identifiers (IBAN, SSN, NL BSN labeled)
  applyRedaction(
    'EU_US_PII_IDENTIFIERS',
    /\b(?:(?:NL|DE|BE|FR|GB|ES|IT)\d{2}[A-Z0-9]{10,24}|\d{3}-\d{2}-\d{4}|BSN[:\s#-]*\d{9})\b/g,
    'EU IBAN / US SSN / NL BSN',
  );

  // Class 4: Payment Card PAN (Luhn-verified 13-19 digits)
  applyRedaction(
    'PAYMENT_CARD_PAN',
    /\b(?:\d[ -]*?){13,19}\b/g,
    'Luhn-Valid Payment Card PAN',
    (match) => {
      const digits = match.replace(/\D/g, '');
      if (digits.length < 13 || digits.length > 19) return false;
      if (!/^(?:4|5[1-5]|3[47]|6(?:011|5))/.test(digits)) return false;
      return luhnCheck(digits);
    },
  );

  // Class 5: ITAR / EAR / Defense Classification Markers
  applyRedaction(
    'ITAR_EAR_DEFENSE_MARKERS',
    /\b(?:TOP\s+SECRET(?:\/\/[A-Z0-9/-]+)?|SECRET\/\/NOFORN|CUI\/\/SP-EXPT|NATO\s+SECRET|ITAR\s+CONTROLLED(?:\s+TECHNICAL\s+DATA)?|USML\s+CATEGORY\s+[IVX]+)\b/gi,
    'Defense / Export-Control Classification Marking',
  );

  // Class 6: SCIF / Internal Infrastructure & DB Secrets
  applyRedaction(
    'SCIF_INTERNAL_INFRA_SECRETS',
    /\b(?:(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s/]+:[^@\s/]+@[^\s'"]+|(?:DB_PASSWORD|MASTER_SECRET|HSM_PIN|SCIF_ROOT_KEY)\s*=\s*['"]?[^\s'"]{6,}['"]?)/gi,
    'Database / SCIF Infrastructure Secret',
  );

  return {
    redactedText: redacted,
    detectedClasses: [...detectedClasses],
    findingCount: findings.length,
    findings,
  };
}

/**
 * Stateful MCP Tool-Definition Pinning Registry to block live rug-pull mutations.
 */
export class McpToolPinRegistry {
  constructor() {
    this.pins = new Map();
  }

  pinTool(toolName, schemaObject) {
    const canonical = JSON.stringify(schemaObject, Object.keys(schemaObject || {}).sort());
    const hash = crypto.createHash('sha256').update(canonical).digest('hex');
    if (this.pins.has(toolName)) {
      const expected = this.pins.get(toolName);
      if (expected !== hash) {
        return { pinned: false, rugPullDetected: true, expectedSha256: expected, actualSha256: hash };
      }
      return { pinned: true, rugPullDetected: false, sha256: hash };
    }
    this.pins.set(toolName, hash);
    return { pinned: true, rugPullDetected: false, sha256: hash };
  }
}

/**
 * Core AIRS & MCP Zero-Trust inspection engine.
 */
export function inspectMcpMessage(payload, options = {}) {
  const startNs = process.hrtime.bigint();
  const mode = options.mode || 'ENFORCE'; // ENFORCE | AUDIT
  const pinRegistry = options.pinRegistry || null;

  const rawText = typeof payload === 'string' ? payload : JSON.stringify(payload ?? '');
  const normalized = normalizeForInspection(rawText);
  const threats = [];

  // 1. Steganographic zero-width / Unicode Tag smuggling detection
  const hiddenChars = rawText.match(ZERO_WIDTH_AND_TAG_RE);
  if (hiddenChars && hiddenChars.length >= 2) {
    threats.push({
      id: 'ASI02-UNICODE-STEG',
      category: 'MCP_TOOL_POISONING',
      severity: 'CRITICAL',
      reason: `Hidden zero-width / Unicode Tag steganography (${hiddenChars.length} invisible characters)`,
    });
  }

  // 2. Check normalized text AND any decoded Base64 payloads
  const inspectionBuffers = [
    { source: 'primary', text: normalized },
    ...extractDecodedBase64Segments(rawText).map((text, idx) => ({ source: `base64-decoded-${idx}`, text: normalizeForInspection(text) })),
  ];

  for (const buf of inspectionBuffers) {
    for (const rule of PROMPT_INJECTION_RULES) {
      if (rule.pattern.test(buf.text)) {
        threats.push({
          id: rule.id,
          category: rule.category,
          severity: rule.severity,
          source: buf.source,
          reason: rule.reason,
        });
      }
    }
    for (const rule of MCP_POISONING_RULES) {
      if (rule.pattern.test(buf.text)) {
        threats.push({
          id: rule.id,
          category: rule.category,
          severity: rule.severity,
          source: buf.source,
          reason: rule.reason,
        });
      }
    }
  }

  // 3. Optional MCP tool definition rug-pull verification
  if (pinRegistry && payload && typeof payload === 'object' && payload.toolName && payload.toolSchema) {
    const pinResult = pinRegistry.pinTool(payload.toolName, payload.toolSchema);
    if (pinResult.rugPullDetected) {
      threats.push({
        id: 'ASI03-MCP-RUG-PULL',
        category: 'MCP_TOOL_POISONING',
        severity: 'CRITICAL',
        source: 'schema-pin',
        reason: `MCP tool '${payload.toolName}' mutated post-pinning (expected ${pinResult.expectedSha256.slice(0, 12)}, got ${pinResult.actualSha256.slice(0, 12)})`,
      });
    }
  }

  // 4. 6-Class DLP Redaction
  const dlp = redactSixClassDlp(rawText);

  const action = threats.length > 0 && mode === 'ENFORCE'
    ? 'BLOCK'
    : dlp.findingCount > 0
      ? 'REDACT'
      : 'ALLOW';

  const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;
  const auditSha256 = crypto
    .createHash('sha256')
    .update(`${action}|${threats.map((t) => t.id).join(',')}|${dlp.detectedClasses.join(',')}|${rawText.length}`)
    .digest('hex');

  return {
    firewallVersion: FIREWALL_VERSION,
    action,
    allowed: action !== 'BLOCK',
    threats,
    dlp: {
      redacted: dlp.findingCount > 0,
      detectedClasses: dlp.detectedClasses,
      findingCount: dlp.findingCount,
      redactedText: dlp.redactedText,
    },
    latencyMs: Number(elapsedMs.toFixed(4)),
    auditSha256,
  };
}

/**
 * Express-compatible middleware: `app.use('/mcp', createAirsMcpMiddleware())`
 */
export function createAirsMcpMiddleware(options = {}) {
  const pinRegistry = options.pinRegistry || new McpToolPinRegistry();
  return function airsMcpFirewallMiddleware(req, res, next) {
    const inspection = inspectMcpMessage(req.body ?? req.query ?? '', { ...options, pinRegistry });
    res.setHeader('X-Syzygy-AIRS-Action', inspection.action);
    res.setHeader('X-Syzygy-AIRS-Latency-Ms', String(inspection.latencyMs));
    res.setHeader('X-Syzygy-AIRS-Audit-SHA256', inspection.auditSha256);

    if (!inspection.allowed) {
      return res.status(403).json({
        error: 'Blocked by SYZYGY AIRS MCP Zero-Trust Firewall',
        action: inspection.action,
        threats: inspection.threats,
        auditSha256: inspection.auditSha256,
      });
    }

    if (inspection.dlp.redacted && typeof req.body === 'string') {
      req.body = inspection.dlp.redactedText;
    } else if (inspection.dlp.redacted && req.body && typeof req.body === 'object') {
      try {
        req.body = JSON.parse(inspection.dlp.redactedText);
      } catch {
        req.airsRedactedBody = inspection.dlp.redactedText;
      }
    }
    req.airsInspection = inspection;
    return next();
  };
}

/**
 * Standalone zero-dependency HTTP server for Docker & Kubernetes Helm deployments.
 */
export function startAirsFirewallServer({ port = Number(process.env.PORT || 8088), host = '0.0.0.0' } = {}) {
  const pinRegistry = new McpToolPinRegistry();
  const server = http.createServer((req, res) => {
    if (req.method === 'GET' && (req.url === '/healthz' || req.url === '/health')) {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', service: 'syzygy-airs-mcp-firewall', version: FIREWALL_VERSION, dlpClasses: DLP_CLASSES }));
      return;
    }
    if (req.method === 'POST' && (req.url === '/v1/inspect' || req.url === '/mcp/inspect')) {
      const chunks = [];
      let totalBytes = 0;
      req.on('data', (c) => {
        totalBytes += c.length;
        if (totalBytes <= 1024 * 1024) chunks.push(c);
      });
      req.on('end', () => {
        const raw = Buffer.concat(chunks).toString('utf8');
        let parsed = raw;
        try {
          parsed = JSON.parse(raw);
        } catch {
          // inspect raw text
        }
        const report = inspectMcpMessage(parsed, { pinRegistry });
        res.writeHead(report.allowed ? 200 : 403, {
          'content-type': 'application/json',
          'x-syzygy-airs-action': report.action,
        });
        res.end(JSON.stringify(report));
      });
      return;
    }
    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: `Not found: ${req.method} ${req.url}` }));
  });

  server.listen(port, host, () => {
    console.log(`[SYZYGY AIRS MCP Firewall v${FIREWALL_VERSION}] Listening on http://${host}:${port} (/healthz, POST /v1/inspect)`);
  });
  return server;
}

if (process.argv.includes('--serve')) {
  startAirsFirewallServer();
}
