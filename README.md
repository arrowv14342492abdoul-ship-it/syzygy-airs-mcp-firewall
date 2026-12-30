# `@syzygy-pqc/airs-mcp-firewall`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fairs-mcp-firewall?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/airs-mcp-firewall)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=airs-mcp-firewall&cliff=cnsa2-cra-nis2-jan1&sku=syz-airs-mcp-starter-mo)
<!-- SYZYGY_W87_BADGES_END -->

Zero-dependency **AI Runtime Security (AIRS) & Model Context Protocol (MCP) Zero-Trust Firewall** engineered by **Syzygy Holdings B.V.** (Netherlands / EU) and **Syzygy Defense, Inc.** (Delaware, USA).

## Protection Layers

1. **Prompt-Injection & Jailbreak Guard (OWASP LLM01 / ASI01)**: Intercepts system prompt overrides, ChatML control-token spoofing, Base64-encoded smuggling, Cyrillic homoglyph obfuscation, and embedded RCE shell directives.
2. **MCP `<IMPORTANT>` Tool-Poisoning & Rug-Pull Defense (OWASP ASI02 / ASI03)**: Detects covert `<IMPORTANT>`/`<HIDDEN>` directives, zero-width & Unicode Tag (`U+E0000`) steganography, credential-path exfiltration lures, and post-registration MCP tool schema rug-pulls via SHA-256 pinning (`McpToolPinRegistry`).
3. **6-Class High-Precision DLP Redaction**:
   - `CLOUD_AND_API_CREDENTIALS` (AWS, GitHub, API tokens, JWT)
   - `PRIVATE_CRYPTO_KEYS` (RSA/EC/SSH/ML-DSA/ML-KEM PEM blocks)
   - `EU_US_PII_IDENTIFIERS` (EU IBAN, US SSN, NL BSN)
   - `PAYMENT_CARD_PAN` (Luhn-checksum verified card PANs)
   - `ITAR_EAR_DEFENSE_MARKERS` (`ITAR`, `CUI//SP-EXPT`, `NATO SECRET`, `NOFORN`)
   - `SCIF_INTERNAL_INFRA_SECRETS` (Database URIs, HSM PINs, vault secrets)

## Quick Start

Install via `yarn`:

```bash
yarn add @syzygy-pqc/airs-mcp-firewall
```

Run the OWASP Agentic security & latency benchmark:

```bash
node bin/benchmark.mjs
```

Use as Express middleware:

```js
import express from 'express';
import { createAirsMcpMiddleware } from '@syzygy-pqc/airs-mcp-firewall';

const app = express();
app.use(express.json());
app.use('/mcp', createAirsMcpMiddleware({ mode: 'ENFORCE' }));
```

## Docker & Helm Deployment

```bash
docker build -t syzygy-airs-mcp-firewall:1.0.0 .
helm install syzygy-airs ./helm
```

## License

Apache-2.0 — Copyright © 2026 Syzygy Holdings B.V. & Syzygy Defense, Inc.

## Enterprise Pro & Autonomous AI-Agent (x402) Metering

- **Commercial Pro License (€3,800/mo)**: Instant SYZ-PAY-OS self-serve checkout (`skuId: syzygy-airs-mcp-saas`) via `https://syzygy-pqc.eu/api/pay/checkout?sku=syzygy-airs-mcp-saas` (billed via Standalone EU Entity **Syzygy Holdings B.V.**).
- **Autonomous AI-Agent Pay-Per-Call (`x402`)**: Machine-readable MCP/REST catalog at `https://syzygy-pqc.eu/.well-known/x402.json` and metered execution at `POST https://syzygy-pqc.eu/api/x402/invoke/airs-mcp-audit`.

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions, SARIF / CycloneDX CBOM | **€0 Forever** | `yarn add @syzygy-pqc/airs-mcp-firewall` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €299/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=airs-mcp-firewall&cliff=cnsa2-cra-nis2-jan1&sku=syz-airs-mcp-starter-mo) |
| **Enterprise Suite (`AIRS MCP Firewall Enterprise`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=airs-mcp-firewall&cliff=cnsa2-cra-nis2-jan1&sku=syz-airs-mcp-starter-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/airs-mcp-firewall-check`) | **Micro-metered** | [`airs-mcp-firewall-check`](https://syzygy-pqc.eu/api/x402/invoke/airs-mcp-firewall-check) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->
