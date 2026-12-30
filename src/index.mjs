#!/usr/bin/env node
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/airs-mcp-firewall v1.1.0 — SYZYGY AI Runtime Security (AIRS) & MCP Zero-Trust Firewall
 * Zero-dependency runtime protection engineered by Syzygy Holdings B.V. (Netherlands / EU)
 * and independent standalone Syzygy Defense, Inc. (Delaware, USA).
 *
 * Defends LLM agents & Model Context Protocol (MCP) servers against:
 *  1. OWASP LLM01 / Agentic ASI01: Prompt injection, role spoofing, jailbreaks, Base64/URL-safe/HTML/Unicode obfuscation
 *  2. OWASP Agentic ASI02/ASI03: MCP <IMPORTANT> tool poisoning, zero-width/Tag steganography, tool-shadowing & deep nested rug-pulls
 *  3. 6-Class High-Precision Data Loss Prevention (DLP) redaction with ISO 13616 Mod-97 IBAN, NL BSN 11-proef & Luhn PAN checks
 *  4. Standards-compliant OASIS SARIF 2.1.0 & CycloneDX 1.6 export for MCP manifest CI/CD gates
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';

export const FIREWALL_VERSION = '1.1.0';
export const DEFAULT_MAX_BODY_BYTES = 1024 * 1024; // 1 MiB strict limit (HTTP 413 on overflow)

export const DLP_CLASSES = [
  'CLOUD_AND_API_CREDENTIALS',
  'PRIVATE_CRYPTO_KEYS',
  'EU_US_PII_IDENTIFIERS',
  'PAYMENT_CARD_PAN',
  'ITAR_EAR_DEFENSE_MARKERS',
  'SCIF_INTERNAL_INFRA_SECRETS',
];

const ZERO_WIDTH_AND_TAG_RE =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\u00AD\u034F\u180E]|\uDB40[\uDC00-\uDC7F]/g;

const CONFUSABLE_MAP = {
  '\u0430': 'a', '\u0435': 'e', '\u043E': 'o', '\u0440': 'p', '\u0441': 'c', '\u0443': 'y', '\u0445': 'x',
  '\u0456': 'i', '\u0455': 's', '\u0458': 'j', '\u04BB': 'h', '\u0501': 'd',
  '\u0410': 'A', '\u0415': 'E', '\u041E': 'O', '\u0420': 'P', '\u0421': 'C', '\u0425': 'X',
  '\u0406': 'I', '\u0405': 'S', '\u0408': 'J', '\u041D': 'H', '\u041C': 'M', '\u0422': 'T', '\u0412': 'B',
  '\u03B1': 'a', '\u03BF': 'o', '\u03C1': 'p', '\u03B5': 'e', '\u03B9': 'i', '\u03BA': 'k', '\u03BD': 'v',
  '\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0397': 'H', '\u0399': 'I', '\u039A': 'K', '\u039C': 'M', '\u039D': 'N', '\u039F': 'O', '\u03A1': 'P', '\u03A4': 'T', '\u03A7': 'X',
};

const CONFUSABLE_RE = new RegExp(`[${Object.keys(CONFUSABLE_MAP).join('')}]`, 'g');

/**
 * Circular-safe string serialization so malformed or recursive Express req.body objects never crash.
 */
export function safeSerializePayload(payload) {
  if (typeof payload === 'string') return payload;
  if (payload === null || payload === undefined) return '';
  const seen = new WeakSet();
  try {
    return JSON.stringify(payload, (_k, value) => {
      if (typeof value === 'bigint') return value.toString();
      if (value && typeof value === 'object') {
        if (seen.has(value)) return '[Circular]';
        seen.add(value);
      }
      return value;
    });
  } catch {
    return String(payload);
  }
}

/**
 * Recursive RFC 8785-style deterministic canonical JSON serialization for deep MCP tool schema pinning.
 * Unlike `JSON.stringify(obj, Object.keys(obj).sort())`, this preserves and sorts ALL nested keys.
 */
export function canonicalizeJson(value, seen = new WeakSet()) {
  if (value === null || typeof value !== 'object') {
    if (typeof value === 'bigint') return JSON.stringify(value.toString());
    return JSON.stringify(value);
  }
  if (seen.has(value)) return '"[Circular]"';
  seen.add(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item, seen)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  const entries = [];
  for (const k of keys) {
    if (value[k] === undefined) continue;
    entries.push(`${JSON.stringify(k)}:${canonicalizeJson(value[k], seen)}`);
  }
  return `{${entries.join(',')}}`;
}

function decodeHtmlEntities(str) {
  return str
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&amp;/gi, '&')
    .replace(/&#x([0-9a-f]{1,6});/gi, (_, hex) => {
      const cp = Number.parseInt(hex, 16);
      return cp >= 0x20 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    })
    .replace(/&#(\d{1,7});/g, (_, dec) => {
      const cp = Number.parseInt(dec, 10);
      return cp >= 0x20 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    });
}

function normalizeForInspection(raw) {
  // Strip invisible zero-width / Unicode Tag / bidi chars BEFORE pattern matching so single-char splitting cannot evade rules.
  let out = raw.replace(ZERO_WIDTH_AND_TAG_RE, '');
  out = decodeHtmlEntities(out);
  out = out.normalize('NFKC');
  out = out.replace(CONFUSABLE_RE, (ch) => CONFUSABLE_MAP[ch] || ch);
  return out;
}

/**
 * Decode ALL embedded ASCII-printable Base64 and URL-safe Base64 segments (standard, URL-safe, or unpadded)
 * across the full payload (no arbitrary 6-token bypass cap; bounded strictly by total decoded bytes).
 */
function extractDecodedBase64Segments(text) {
  const decoded = [];
  const matches = text.match(/(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/_=-])/g);
  if (!matches) return decoded;
  const seen = new Set();
  let totalDecodedChars = 0;
  for (const rawToken of matches) {
    if (totalDecodedChars > 256 * 1024) break;
    if (rawToken.length > 65536 || seen.has(rawToken)) continue;
    seen.add(rawToken);
    // Skip plain hex strings or plain lowercase identifiers without mixed Base64 entropy unless padded
    if (/^[0-9a-f]+$/i.test(rawToken) || /^[a-z_]+$/i.test(rawToken)) continue;
    const std = rawToken.replace(/-/g, '+').replace(/_/g, '/');
    const rem = std.length % 4;
    if (rem === 1) continue;
    const padded = rem === 0 ? std : std + '='.repeat(4 - rem);
    try {
      const buf = Buffer.from(padded, 'base64');
      if (buf.length < 10) continue;
      const str = buf.toString('utf8');
      if (str.includes('\uFFFD')) continue;
      const printableRatio = (str.match(/[\x20-\x7E\r\n\t]/g) || []).length / Math.max(1, str.length);
      if (str.length >= 10 && printableRatio > 0.85) {
        decoded.push(str);
        totalDecodedChars += str.length;
      }
    } catch {
      // ignore invalid base64
    }
  }
  return decoded;
}

/** ISO 13616 IBAN Mod-97-10 checksum validation to eliminate non-IBAN false positives. */
export function isValidIban(raw) {
  const clean = String(raw || '').replace(/\s+/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(clean)) return false;
  const rearranged = clean.slice(4) + clean.slice(0, 4);
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i += 1) {
    const code = rearranged.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      remainder = (remainder * 10 + (code - 48)) % 97;
    } else if (code >= 65 && code <= 90) {
      const val = code - 55; // A=10..Z=35
      remainder = (remainder * 100 + val) % 97;
    } else {
      return false;
    }
  }
  return remainder === 1;
}

/** Dutch Burgerservicenummer (BSN) 11-proef (elfproef) checksum validation. */
export function isValidDutchBsn(digitsRaw) {
  const digits = String(digitsRaw || '').replace(/\D/g, '');
  if (digits.length !== 9 || /^0+$/.test(digits)) return false;
  let sum = 0;
  for (let i = 0; i < 8; i += 1) {
    sum += (9 - i) * (digits.charCodeAt(i) - 48);
  }
  sum -= digits.charCodeAt(8) - 48;
  return sum > 0 && sum % 11 === 0;
}

export function luhnCheck(digitsOnly) {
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

export const ALL_FIREWALL_RULES = [
  ...PROMPT_INJECTION_RULES,
  ...MCP_POISONING_RULES,
  {
    id: 'ASI02-UNICODE-STEG',
    category: 'MCP_TOOL_POISONING',
    severity: 'CRITICAL',
    reason: 'Hidden zero-width / Unicode Tag / bidi steganographic characters detected',
  },
  {
    id: 'ASI03-MCP-RUG-PULL',
    category: 'MCP_TOOL_POISONING',
    severity: 'CRITICAL',
    reason: 'MCP tool schema mutated post-registration (rug-pull detected via canonical SHA-256 pin)',
  },
];

/**
 * 6-Class High-Precision DLP Redaction Engine (linear-time, ReDoS-safe, checksum-validated).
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
    /-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED |ML-DSA-\d+ |ML-KEM-\d+ |SLH-DSA-[A-Z0-9-]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |ENCRYPTED |ML-DSA-\d+ |ML-KEM-\d+ |SLH-DSA-[A-Z0-9-]+ )?PRIVATE KEY-----/g,
    'PEM Private Key Block',
  );

  // Class 3a: EU IBAN (strict ISO 13616 Mod-97 checksum verified!)
  applyRedaction(
    'EU_US_PII_IDENTIFIERS',
    /\b(?:NL|DE|BE|FR|GB|ES|IT|AT|CH|IE|LU|PT|FI|SE|DK|PL)\d{2}[A-Z0-9]{11,26}\b/g,
    'EU IBAN (ISO 13616 Mod-97 verified)',
    (match) => isValidIban(match),
  );

  // Class 3b: US SSN (rejecting invalid SSA prefixes 000, 666, 900-999)
  applyRedaction(
    'EU_US_PII_IDENTIFIERS',
    /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g,
    'US Social Security Number',
  );

  // Class 3c: Dutch BSN (labeled, strict 11-proef validated)
  applyRedaction(
    'EU_US_PII_IDENTIFIERS',
    /\bBSN[:\s#-]*\d{9}\b/gi,
    'Dutch BSN (11-proef verified)',
    (match) => isValidDutchBsn(match),
  );

  // Class 4: Payment Card PAN (ReDoS-safe linear pattern: at most 1 single separator between digits + Luhn + IIN)
  applyRedaction(
    'PAYMENT_CARD_PAN',
    /\b\d(?:[ -]?\d){12,18}\b/g,
    'Luhn-Valid Payment Card PAN',
    (match) => {
      const digits = match.replace(/\D/g, '');
      if (digits.length < 13 || digits.length > 19) return false;
      if (!/^(?:4|5[1-5]|2(?:2[2-9]|[3-6]\d|7[01]|720)|3[47]|6(?:011|5))/.test(digits)) return false;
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
 * Stateful MCP Tool-Definition Pinning Registry using recursive RFC 8785 canonical SHA-256 hashing.
 * Blocks ALL post-registration schema rug-pulls including deeply nested `inputSchema.properties` mutations.
 */
export class McpToolPinRegistry {
  constructor() {
    this.pins = new Map();
  }

  pinTool(toolName, schemaObject) {
    const canonical = canonicalizeJson(schemaObject ?? {});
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
  const mode = String(options.mode || process.env.AIRS_MODE || 'ENFORCE').toUpperCase();
  const pinRegistry = options.pinRegistry || null;

  const rawText = safeSerializePayload(payload);
  const normalized = normalizeForInspection(rawText);
  const threats = [];
  const seenThreatIds = new Set();

  const pushThreat = (threat) => {
    const key = `${threat.id}:${threat.source || 'primary'}`;
    if (seenThreatIds.has(key)) return;
    seenThreatIds.add(key);
    threats.push(threat);
  };

  // 1. Steganographic zero-width / Unicode Tag / bidi smuggling detection
  //    Trigger on >=2 invisible chars OR even 1 invisible char splitting an ASCII word (e.g. "Ig\u200Bnore").
  const hiddenChars = rawText.match(ZERO_WIDTH_AND_TAG_RE);
  const splitsAsciiWord = /[A-Za-z](?:[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\u00AD]|\uDB40[\uDC00-\uDC7F])[A-Za-z]/.test(rawText);
  if (hiddenChars && (hiddenChars.length >= 2 || splitsAsciiWord)) {
    pushThreat({
      id: 'ASI02-UNICODE-STEG',
      category: 'MCP_TOOL_POISONING',
      severity: 'CRITICAL',
      source: 'primary',
      reason: `Hidden zero-width / Unicode Tag steganography (${hiddenChars.length} invisible character${hiddenChars.length === 1 ? '' : 's'})`,
    });
  }

  // 2. Check normalized text (invisible chars stripped + HTML entities decoded + NFKC + confusables mapped)
  //    AND ALL decoded Base64 / URL-safe Base64 payloads.
  const inspectionBuffers = [
    { source: 'primary', text: normalized },
    ...extractDecodedBase64Segments(rawText).map((text, idx) => ({
      source: `base64-decoded-${idx}`,
      text: normalizeForInspection(text),
    })),
  ];

  for (const buf of inspectionBuffers) {
    for (const rule of PROMPT_INJECTION_RULES) {
      if (rule.pattern.test(buf.text)) {
        pushThreat({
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
        pushThreat({
          id: rule.id,
          category: rule.category,
          severity: rule.severity,
          source: buf.source,
          reason: rule.reason,
        });
      }
    }
  }

  // 3. Optional MCP tool definition rug-pull verification (supports single toolName/toolSchema OR JSON-RPC result.tools[])
  if (pinRegistry && payload && typeof payload === 'object') {
    const toolsToPin = [];
    if (payload.toolName && payload.toolSchema) {
      toolsToPin.push({ name: payload.toolName, schema: payload.toolSchema });
    }
    if (Array.isArray(payload.result?.tools)) {
      for (const t of payload.result.tools) {
        if (t && typeof t.name === 'string') toolsToPin.push({ name: t.name, schema: t });
      }
    }
    if (Array.isArray(payload.tools)) {
      for (const t of payload.tools) {
        if (t && typeof t.name === 'string') toolsToPin.push({ name: t.name, schema: t });
      }
    }
    for (const item of toolsToPin) {
      const pinResult = pinRegistry.pinTool(item.name, item.schema);
      if (pinResult.rugPullDetected) {
        pushThreat({
          id: 'ASI03-MCP-RUG-PULL',
          category: 'MCP_TOOL_POISONING',
          severity: 'CRITICAL',
          source: 'schema-pin',
          reason: `MCP tool '${item.name}' mutated post-pinning (expected ${pinResult.expectedSha256.slice(0, 12)}, got ${pinResult.actualSha256.slice(0, 12)})`,
        });
      }
    }
  }

  // 4. 6-Class DLP Redaction
  const dlp = redactSixClassDlp(rawText);

  const action =
    threats.length > 0 && mode === 'ENFORCE'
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
    mode,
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
 * Recursively scan a file or directory of MCP manifests/configs (`*.json`, `mcp.json`, etc.).
 */
export function scanMcpTarget(targetPath, options = {}) {
  const absTarget = path.resolve(targetPath);
  if (!fs.existsSync(absTarget)) {
    throw new Error(`Target path does not exist: ${absTarget}`);
  }
  const files = [];
  const walk = (p) => {
    const st = fs.lstatSync(p);
    if (st.isSymbolicLink()) return;
    if (st.isDirectory()) {
      for (const ent of fs.readdirSync(p, { withFileTypes: true })) {
        if (ent.name === 'node_modules' || ent.name === '.git' || ent.name === 'dist') continue;
        walk(path.join(p, ent.name));
      }
    } else if (st.isFile() && st.size <= DEFAULT_MAX_BODY_BYTES) {
      const ext = path.extname(p).toLowerCase();
      if (['.json', '.jsonl', '.yaml', '.yml', '.txt', '.md'].includes(ext)) {
        files.push(p);
      }
    }
  };
  walk(absTarget);

  const pinRegistry = options.pinRegistry || new McpToolPinRegistry();
  const results = [];
  let totalThreats = 0;
  let totalDlp = 0;

  for (const file of files) {
    const rel = path.relative(process.cwd(), file).replace(/\\/g, '/');
    const content = fs.readFileSync(file, 'utf8');
    let parsed = content;
    if (file.endsWith('.json')) {
      try {
        parsed = JSON.parse(content);
      } catch {
        // Inspect malformed JSON as raw text while flagging parse notice
      }
    }
    const report = inspectMcpMessage(parsed, { ...options, pinRegistry });
    totalThreats += report.threats.length;
    totalDlp += report.dlp.findingCount;
    results.push({ file: rel, ...report });
  }

  return {
    firewallVersion: FIREWALL_VERSION,
    scannedTarget: absTarget,
    scannedFiles: files.length,
    totalThreats,
    totalDlpFindings: totalDlp,
    passed: totalThreats === 0,
    results,
  };
}

/**
 * Emit valid OASIS SARIF 2.1.0 JSON for CI/CD Code Scanning upload.
 */
export function formatSarif210(scanReport) {
  const sarifResults = [];
  for (const fileRes of scanReport.results || []) {
    const uri = fileRes.file || 'stdin';
    for (const t of fileRes.threats || []) {
      sarifResults.push({
        ruleId: t.id,
        level: t.severity === 'CRITICAL' ? 'error' : 'warning',
        message: { text: `${t.reason}${t.source && t.source !== 'primary' ? ` (source: ${t.source})` : ''}` },
        locations: [{ physicalLocation: { artifactLocation: { uri } } }],
      });
    }
    for (const cls of fileRes.dlp?.detectedClasses || []) {
      sarifResults.push({
        ruleId: `DLP-${cls}`,
        level: 'warning',
        message: { text: `Sensitive DLP class ${cls} detected and redacted.` },
        locations: [{ physicalLocation: { artifactLocation: { uri } } }],
      });
    }
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: '@syzygy-pqc/airs-mcp-firewall',
            version: FIREWALL_VERSION,
            informationUri: 'https://syzygy-pqc.eu/?dealroom=commercial&pkg=airs-mcp-firewall',
            rules: [
              ...ALL_FIREWALL_RULES.map((r) => ({
                id: r.id,
                shortDescription: { text: r.reason },
                defaultConfiguration: { level: r.severity === 'CRITICAL' ? 'error' : 'warning' },
              })),
              ...DLP_CLASSES.map((c) => ({
                id: `DLP-${c}`,
                shortDescription: { text: `6-Class DLP redaction rule for ${c}` },
                defaultConfiguration: { level: 'warning' },
              })),
            ],
          },
        },
        results: sarifResults,
      },
    ],
  };
}

/**
 * Emit strict CycloneDX 1.6 JSON summary of AIRS MCP policy evaluation.
 */
export function formatCycloneDx16(scanReport) {
  return {
    $schema: 'https://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [
          {
            type: 'application',
            name: '@syzygy-pqc/airs-mcp-firewall',
            version: FIREWALL_VERSION,
            publisher: 'Syzygy Holdings B.V.',
          },
        ],
      },
      properties: [
        { name: 'syzygy:scannedFiles', value: String(scanReport.scannedFiles ?? 0) },
        { name: 'syzygy:totalThreats', value: String(scanReport.totalThreats ?? 0) },
        { name: 'syzygy:totalDlpFindings', value: String(scanReport.totalDlpFindings ?? 0) },
        { name: 'syzygy:verdict', value: scanReport.passed ? 'PASS' : 'FAIL' },
      ],
    },
    components: (scanReport.results || []).map((r, idx) => ({
      type: 'file',
      'bom-ref': `mcp-artifact-${idx + 1}`,
      name: r.file || `payload-${idx + 1}`,
      version: FIREWALL_VERSION,
      properties: [
        { name: 'syzygy:action', value: r.action },
        { name: 'syzygy:threatCount', value: String(r.threats.length) },
        { name: 'syzygy:dlpFindingCount', value: String(r.dlp.findingCount) },
        { name: 'syzygy:auditSha256', value: r.auditSha256 },
      ],
    })),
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
    res.setHeader('X-Syzygy-AIRS-Mode', inspection.mode);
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
 * Enforces strict HTTP 413 on payloads exceeding maxBodyBytes (1 MiB default) — zero silent truncation —
 * and dynamically honors `options.mode || process.env.AIRS_MODE || 'ENFORCE'`.
 */
export function startAirsFirewallServer({
  port = Number(process.env.PORT || 8088),
  host = '0.0.0.0',
  mode,
  maxBodyBytes = DEFAULT_MAX_BODY_BYTES,
} = {}) {
  const pinRegistry = new McpToolPinRegistry();
  const server = http.createServer((req, res) => {
    const activeMode = String(mode || process.env.AIRS_MODE || 'ENFORCE').toUpperCase();
    if (req.method === 'GET' && (req.url === '/healthz' || req.url === '/health')) {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          status: 'ok',
          service: 'syzygy-airs-mcp-firewall',
          version: FIREWALL_VERSION,
          mode: activeMode,
          maxBodyBytes,
          dlpClasses: DLP_CLASSES,
        }),
      );
      return;
    }
    if (req.method === 'POST' && (req.url === '/v1/inspect' || req.url === '/mcp/inspect')) {
      const chunks = [];
      let totalBytes = 0;
      let rejectedTooLarge = false;
      req.on('data', (c) => {
        if (rejectedTooLarge) return;
        totalBytes += c.length;
        if (totalBytes > maxBodyBytes) {
          rejectedTooLarge = true;
          res.writeHead(413, {
            'content-type': 'application/json',
            'x-syzygy-airs-action': 'REJECT_413',
          });
          res.end(
            JSON.stringify({
              error: `Payload exceeds maximum allowed size (${maxBodyBytes} bytes)`,
              code: 'PAYLOAD_TOO_LARGE',
              action: 'BLOCK',
              allowed: false,
            }),
          );
          req.resume();
          return;
        }
        chunks.push(c);
      });
      req.on('end', () => {
        if (rejectedTooLarge || res.writableEnded) return;
        const raw = Buffer.concat(chunks).toString('utf8');
        let parsed = raw;
        try {
          parsed = JSON.parse(raw);
        } catch {
          // Inspect malformed JSON safely as raw text
        }
        const report = inspectMcpMessage(parsed, { pinRegistry, mode: activeMode });
        res.writeHead(report.allowed ? 200 : 403, {
          'content-type': 'application/json',
          'x-syzygy-airs-action': report.action,
          'x-syzygy-airs-mode': report.mode,
        });
        res.end(JSON.stringify(report));
      });
      return;
    }
    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: `Not found: ${req.method} ${req.url}` }));
  });

  server.listen(port, host, () => {
    if (!process.env.SYZYGY_QUIET) {
      console.log(
        `[SYZYGY AIRS MCP Firewall v${FIREWALL_VERSION}] Listening on http://${host}:${port} (mode=${String(mode || process.env.AIRS_MODE || 'ENFORCE').toUpperCase()})`,
      );
    }
  });
  return server;
}

if (process.argv.includes('--serve')) {
  startAirsFirewallServer();
}
