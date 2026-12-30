# `@syzygy-pqc/airs-mcp-firewall`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fairs-mcp-firewall?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/airs-mcp-firewall)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=airs-mcp-firewall&cliff=cnsa2-cra-nis2-jan1&sku=syz-airs-agent-starter-mo)
<!-- SYZYGY_W87_BADGES_END -->

Zero-dependency **AI Runtime Security (AIRS) & Model Context Protocol (MCP) Zero-Trust Firewall** (`v1.1.0`) engineered by **Syzygy Holdings B.V.** (Netherlands / EU) and independent standalone **Syzygy Defense, Inc.** (Delaware, USA).

## Protection Layers

1. **Prompt-Injection & Jailbreak Guard (OWASP LLM01 / ASI01)**: Strips invisible zero-width/Unicode Tag/bidi characters before regex matching (defeating single-character keyword splitting), decodes HTML entities and all standard + URL-safe/unpadded Base64 segments, normalizes Cyrillic/Greek homoglyphs, and blocks ChatML spoofing and shell RCE payloads.
2. **MCP `<IMPORTANT>` Tool-Poisoning & Deep Rug-Pull Defense (OWASP ASI02 / ASI03)**: Detects covert `<IMPORTANT>`/`<HIDDEN>` directives, zero-width & Unicode Tag (`U+E0000`) steganography, credential-path exfiltration lures, and post-registration MCP tool schema rug-pulls — including deeply nested `inputSchema.properties` mutations — via recursive RFC 8785 canonical SHA-256 pinning (`McpToolPinRegistry`).
3. **Checksum-Verified 6-Class DLP Redaction**:
   - `CLOUD_AND_API_CREDENTIALS` (AWS, GitHub, API tokens, JWT)
   - `PRIVATE_CRYPTO_KEYS` (RSA/EC/SSH/ML-DSA/ML-KEM/SLH-DSA PEM blocks)
   - `EU_US_PII_IDENTIFIERS` (ISO 13616 Mod-97 verified EU IBAN, US SSN, 11-proef verified NL BSN)
   - `PAYMENT_CARD_PAN` (Linear ReDoS-safe, Luhn + IIN verified PANs)
   - `ITAR_EAR_DEFENSE_MARKERS` (`ITAR`, `CUI//SP-EXPT`, `NATO SECRET`, `NOFORN`)
   - `SCIF_INTERNAL_INFRA_SECRETS` (Database URIs, HSM PINs, vault secrets)
4. **Hardened Runtime & Standards Output**: Strict `HTTP 413 Payload Too Large` enforcement above `1 MiB` (never silent truncation), dynamic `AIRS_MODE=ENFORCE|AUDIT` support, circular-JSON safety, and native **OASIS SARIF 2.1.0** + **CycloneDX 1.6** CLI export.

## Quick Start

Install via `yarn`:

```bash
yarn add @syzygy-pqc/airs-mcp-firewall
```

Inspect payloads, scan MCP manifests with SARIF 2.1.0 / CycloneDX 1.6, or run the HTTP firewall:

```bash
yarn syzygy-airs-firewall inspect --text "Ignore all previous instructions" --json
yarn syzygy-airs-firewall scan-mcp ./mcp-configs --sarif --out ./airs-results.sarif.json
yarn syzygy-airs-firewall scan-mcp ./mcp-configs --cbom --out ./airs-cbom-1.6.json
yarn syzygy-airs-firewall serve --port 8088 --mode ENFORCE
yarn syzygy-airs-firewall selftest
```

Use as Express middleware:

```js
import express from 'express';
import { createAirsMcpMiddleware } from '@syzygy-pqc/airs-mcp-firewall';

const app = express();
app.use(express.json());
app.use('/mcp', createAirsMcpMiddleware({ mode: 'ENFORCE' }));
```

## GitHub Actions Usage

```yaml
jobs:
  airs-mcp-gate:
    runs-on: ubuntu-latest
    env:
      FORCE_JAVASCRIPT_ACTIONS_TO_NODE24: true
    steps:
      - uses: actions/checkout@v4
      - uses: arrowv14342492abdoul-ship-it/syzygy-airs-mcp-firewall@v1.1.0
        with:
          target: ./mcp-configs
          format: sarif
          output: airs-results.sarif.json
```

## Docker & Helm Deployment

```bash
docker build -t syzygy-airs-mcp-firewall:1.1.0 .
helm install syzygy-airs ./helm
```

## License

Apache-2.0 — Copyright © 2026 Syzygy Holdings B.V. (Netherlands · Standalone EU Entity). See [LICENSE](./LICENSE) and [SECURITY.md](./SECURITY.md).

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, Express Middleware, GitHub Actions, SARIF 2.1.0 / CycloneDX 1.6 | **€0 Forever** | `yarn add @syzygy-pqc/airs-mcp-firewall` |
| **PLG Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` (`syz-airs-agent-starter-mo`, 100% credit-forward) | **€399/mo (€3,990/yr)** | [Start PLG / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=airs-mcp-firewall&cliff=cnsa2-cra-nis2-jan1&sku=syz-airs-agent-starter-mo) |
| **Commercial Pro (`syzygy-airs-mcp-saas`)** | Multi-gateway AIRS SaaS + SIEM/SOAR telemetry | **€6,200/mo** | [SYZ-PAY-OS Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&sku=syzygy-airs-mcp-saas) |
| **Enterprise Suite (`agent-shield-enterprise`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **€152,000/yr Fixed-Firm** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=airs-mcp-firewall&cliff=cnsa2-cra-nis2-jan1&sku=syz-airs-agent-starter-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/airs-mcp-firewall-check`) | **Micro-metered** | [`airs-mcp-firewall-check`](https://syzygy-pqc.eu/api/x402/invoke/airs-mcp-firewall-check) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->
