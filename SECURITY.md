# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.x     | Yes       |

## Reporting a Vulnerability

Please report security vulnerabilities responsibly to **security@paymos.io**.
Do **not** open public GitHub issues for security bugs, credential leaks, or cryptographic verification bypasses.

Include:
- Affected version of `pothos-paymos` and Node.js / runtime version
- Minimal reproduction case (with synthetic test values only — never include live API keys, signing secrets, or webhook secrets)
- Potential impact and suggested remediation, if known

## Built-In Security Guarantees

- **Zero runtime dependencies**: uses only Node.js built-ins (`node:crypto`, `node:dns/promises`, `node:http`, `node:https`, `node:net`) and structural Pothos GraphQL v4 types with zero hard imports of `@pothos/core` or `graphql`.
- **Strict host lock & DNS-pinned SSRF protection**: defaults exclusively to `https://api.paymos.io`, applies an allowlist-first IPv6 `2000::/3` classifier minus special-purpose subranges and a full 32-bit BigInt IPv4 non-public CIDR denylist, rejects `%` zone IDs and bracketed IPv4 literals, pins the verified IP into socket connect (`agent: false`), bans 3xx redirects, enforces wall-clock Slowloris deadlines, and caps upstream responses at 1 MiB.
- **Branchless constant-time dual-secret webhook HMAC-SHA256**: verifies `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}`), enforces strict HTTP pre-body framing (`405 -> 413 -> 415 -> 400` and Slowloris `408` with `Connection: close` flushed before socket destroy), environment isolation (`is_test`), binary min-heap TTL replay protection, and monotonic 9-state invoice lifecycle reconciliation.
- **Fail-closed GraphQL schema & error scrubbing**: `PaymosInvoice.hostedCheckoutUrl` is validated against the Paymos checkout allowlist (`https://checkout.paymos.io/invoice/{id}`, `https://pay.paymos.io/i/{id}`) bound to `invoice_id`; `createPaymosErrorFormatter` and `scrubGraphQLResult` scrub credentials and mask unexpected error internals with static safe RFC 9457 `PaymosProblem` details.
- **Linear-time `O(N)` secret redactor**: scrubs API keys, signing secrets, webhook secrets, multi-scheme authorization headers, URL userinfo, webhook signatures, ANSI/VT500/nested-SGR evasion sequences, and diamond-DAG recursive objects/Maps/Sets/Errors/URLs/URLSearchParams/Headers.
