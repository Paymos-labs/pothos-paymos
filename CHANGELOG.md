# Changelog

All notable changes to `pothos-paymos` are documented in this file.

## [Unreleased]

## [1.0.2] - 2027-01-01

- fix(plugins): enforce fail-closed auth, refund/lock guards, and invoice ownership across 23 plugins

## [1.0.1] - 2027-01-01

- fix(plugins): normalize LF contract SHA-256 across 38 plugins and dynamic POM JAR versions in 8 Java CIs

## [1.0.0] - 2026-12-20

### Added
- Zero-runtime-dependency TypeScript Pothos GraphQL v4 plugin & schema toolkit (`registerPaymosSchema`, `PaymosPothosPlugin`, `registerPaymosPlugin`) with structural Pothos v4 types compatible with `@pothos/core@^4.0.0` and `graphql@^16.0.0` under `--strict --exactOptionalPropertyTypes --skipLibCheck false`.
- Canonical Pothos GraphQL enums (`PaymosInvoiceStatus`, `PaymosAssetCode`, `PaymosDepositNetwork`, `PaymosWithdrawalNetwork`, `PaymosPaymentChannelStatus`, `PaymosRefundMode`, `PaymosWithdrawalStatus`, `PaymosChannelDepositStatus`), object types (string-only monetary fields, fail-closed `hostedCheckoutUrl` bound to `invoice_id`, RFC 9457 `PaymosProblem`), input types, 11 queries, and 7 mutations.
- `createPaymosErrorFormatter` and `scrubGraphQLResult` for RFC 9457 GraphQL error formatting and `O(V+E)` credential scrubbing across GraphQL responses, extensions, and structured payloads.
- Full canonical Paymos Merchant API v1 client (`PaymosClient` / `PaymosServerClient`), DNS-pinned SSRF-hardened `node:https`/`node:http` transport, HMAC-SHA256 request signer, dual-secret constant-time webhook handler (Node `http` + Web Fetch), monotonic 9-state invoice reconciler, and strictly `O(N)` secret redactor.
