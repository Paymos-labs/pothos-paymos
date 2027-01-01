# pothos-paymos

Zero-runtime-dependency TypeScript [Pothos GraphQL](https://pothos-graphql.dev/) v4 plugin & schema toolkit for [Paymos](https://paymos.io) custodial crypto payment processing: canonical GraphQL enums, object types (with string-only monetary amounts and fail-closed `hostedCheckoutUrl` allowlist validation bound to `invoiceId`), input types, fail-closed `authorize`-guarded queries and mutations (with opt-in `enableRefunds` and `enablePayouts` gates), RFC 9457 error formatting (`createPaymosErrorFormatter`), `O(V+E)` GraphQL result scrubbing (`scrubGraphQLResult`), dual-secret constant-time webhook middleware with monotonic 9-state invoice reconciliation, DNS-pinned SSRF-hardened HMAC-SHA256 client, and strictly `O(N)` secret redaction.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Zero Runtime Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](./package.json)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.7-blue.svg)](./tsconfig.json)
[![Pothos GraphQL](https://img.shields.io/badge/Pothos-v4-6b46c1.svg)](https://pothos-graphql.dev/)

---

## Features

- **Zero runtime dependencies (`dependencies: {}`)**: Uses only Node.js built-ins (`node:crypto`, `node:dns/promises`, `node:http`, `node:https`, `node:net`). `@pothos/core` (`^4.0.0`) and `graphql` (`^16.0.0`) are optional peer dependencies with pure structural TypeScript compatibility under `--strict --exactOptionalPropertyTypes --skipLibCheck false` and zero emitted imports of `@pothos/core` or `graphql` in `dist/`.
- **Dual ESM & CJS build**: Ships both ESM (`import`) and CommonJS (`require`) entry points with full `.d.ts` and `.d.cts` declarations for Node.js `>= 20`.
- **Canonical Pothos v4 Schema Registration (`registerPaymosSchema`)**: Registers strongly-typed Paymos GraphQL enums, object types, input types, 6 base payment queries and 4 base payment mutations (plus opt-in refund and payout/balance operations via `enableRefunds: true` and `enablePayouts: true`) onto any `new SchemaBuilder(...)` instance, bound via `ctx.paymos` or an injected `PaymosServerClient`.
- **Optional Pothos v4 Plugin (`PaymosPothosPlugin` / `registerPaymosPlugin`)**: Zero-dep structural `BasePlugin`-compatible plugin that scrubs resolver errors into RFC 9457 `PaymosGraphQLError` (works in `scrubErrors`-only mode without `authorize`) and optionally auto-registers the Paymos schema during `beforeBuild()` when `autoRegisterSchema: true` and `authorize` are provided.
- **Fail-Closed GraphQL Security**:
  - **Mandatory `authorize(action, context)` callback:** `registerPaymosSchema` throws `TypeError` when `authorize` is omitted. `authorize` runs **before** argument validation, client resolution, and any upstream Paymos API call; returning `false` or throwing an arbitrary `Error` fails closed with HTTP `403` `forbidden` `PaymosGraphQLError` without leaking internal details.
  - **Opt-in money operations:** Refund fields (`paymosRefund`, `paymosRefunds`, `createPaymosRefund`) require `enableRefunds: true`, and balance/withdrawal fields (`paymosBalances`, `paymosWithdrawal`, `paymosWithdrawals`, `createPaymosWithdrawal`, `cancelPaymosWithdrawal`) require `enablePayouts: true`. Both default to `false`.
  - `PaymosInvoice.hostedCheckoutUrl` and `PaymosInvoice.paymentUrl` are strictly validated against the Paymos Hosted Checkout allowlist (`https://checkout.paymos.io/invoice/{invoice_id}` and `https://pay.paymos.io/i/{invoice_id}`) bound to `invoice_id`.
  - All monetary fields across the entire GraphQL schema are canonical decimal strings — never floating-point `Float` or `Int`.
  - `createPaymosErrorFormatter()` produces RFC 9457 `extensions.paymosProblem` objects with static safe `detail` strings for unexpected errors (never leaking secrets, raw stack traces, or internal exception details).
  - `scrubGraphQLResult(value)` scrubs accidental credentials across GraphQL responses, errors, extensions, `Map`, `Set`, `Error`, `URL`, `URLSearchParams`, `Headers`, object keys, circular references, and diamond DAGs in strictly `O(V + E)` time.
- **Hardened Webhook Handler (`createPaymosWebhookHandler`)**: Works with both Node.js `http.IncomingMessage`/`ServerResponse` and Web Fetch `Request`/`Response`. Enforces exact `405 -> 413 -> 415 -> 400` pre-body framing and Slowloris `408` with `Connection: close`, branchless dual-secret constant-time `X-Webhook-Signature` HMAC-SHA256 verification, binary min-heap TTL replay protection, `is_test` partition isolation, and monotonic 9-state invoice reconciliation (including reorg rewinds and `invoice.paid_late`).
- **DNS-Pinned SSRF-Hardened Client (`PaymosClient` / `PaymosServerClient`)**: Direct `node:https` transport with `agent: false`, allowlist-first IPv6 `2000::/3` minus special subranges and full 32-bit BigInt IPv4 CIDR denylist, DNS-pinning into socket connect, strict `https://api.paymos.io` host lock, 3xx redirect ban, wall-clock Slowloris deadline, and `<= 1 MiB` response cap.

---

## Paymos Product & Protocol Fidelity

- **Custodial model**: Unified double-entry merchant balances per asset kept separately in the Paymos ledger — no forced conversion, no cards, no fiat/bank off-ramps, no reserves or rolling reserves.
- **5 Supported Crypto Assets (strict separation)**:
  - **4 stablecoins**: `USDT`, `USDC`, `USD1`, `DAI` (2 invoice decimal places).
  - **1 gold-backed asset**: `XAUT` (`ERC20`-only, 6 invoice decimal places).
- **45 ISO 4217 Fiat Pricing Currencies**: `JPY`, `KRW`, `VND`, `CLP` (`0` decimals); `BHD`, `KWD` (`3` decimals); 39 additional fiats (`2` decimals).
- **13 Mainnet Deposit Networks vs 11 Withdrawal / Payment Channel Networks**: `TRC20` (`728126428`), `ERC20` (`1`), `BEP20` (`56`), `POLYGON` (`137`), `ARBITRUM` (`42161`), `OPTIMISM` (`10`), `BASE` (`8453`), `TON` (`-239`), `AVAX` (`43114`), `SOL` (`-2`), `PLASMA` (`9745`), plus deposit-only `NEAR` (`-15`) and `SUI` (`-21`). Testnet `TON_TESTNET` (`-3`) is accepted only on sandbox payloads (`is_test: true`).
- **Pricing**: Standard **1.0%** incoming processing fee (floored/rounded down; configurable `0`–`100` integer payer fee pass-through; reduced down to **0.3%** on request for high-volume merchants) and **0% Paymos withdrawal commission** (disclosed subsidised network fee only). See [Paymos Pricing](https://paymos.io/pricing).
- **Onboarding**: Self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up.
- **Single Shared API Host**: Both Production and Sandbox run on `https://api.paymos.io` (selected strictly by key prefix: `pk_live_*`/`rk_live_*` vs `pk_test_*`/`rk_test_*`).

---

## Installation

```bash
npm install pothos-paymos @pothos/core graphql
```

Requires Node.js `>= 20.0.0`. `@pothos/core` (`^4.0.0`) and `graphql` (`^16.0.0`) are optional peer dependencies.

---

## Quick Start: Pothos GraphQL v4 Schema

```ts
import SchemaBuilder from "@pothos/core";
import { graphql } from "graphql";
import {
  createPaymosClient,
  createPaymosErrorFormatter,
  registerPaymosSchema,
  scrubGraphQLResult,
  type PaymosGraphQLContext,
} from "pothos-paymos";

const paymos = createPaymosClient({
  apiKey: process.env.PAYMOS_PAYMENT_KEY!, // pk_live_* or pk_test_*
  apiSecret: process.env.PAYMOS_PAYMENT_SECRET!, // sk_live_* or sk_test_*
  // Optional Payout key pair (rk_* + sk_*) for paymosBalances & withdrawals:
  payoutApiKey: process.env.PAYMOS_PAYOUT_KEY,
  payoutApiSecret: process.env.PAYMOS_PAYOUT_SECRET,
  defaultProjectId: process.env.PAYMOS_PROJECT_ID,
  environment: "live", // or "sandbox"
});

const builder = new SchemaBuilder<{
  Context: PaymosGraphQLContext & { userId?: string; role?: "merchant" | "finance" };
}>({});

// Registers base Paymos queries & mutations; `authorize` is required (fails closed if omitted).
// Refunds and payouts/balances are strictly opt-in (`enableRefunds` / `enablePayouts` default to `false`).
registerPaymosSchema(builder, {
  authorize: (action, ctx) => {
    const appCtx = ctx as PaymosGraphQLContext & { userId?: string; role?: string };
    if (!appCtx?.userId) return false;
    if (action.scope === "refund" || action.scope === "payout") {
      return appCtx.role === "finance";
    }
    return appCtx.role === "merchant" || appCtx.role === "finance";
  },
  enableRefunds: false,
  enablePayouts: false,
});

const schema = builder.toSchema();
const formatError = createPaymosErrorFormatter();

const rawResult = await graphql({
  schema,
  source: /* GraphQL */ `
    mutation CreateOrderInvoice($input: CreatePaymosInvoiceInput!) {
      createPaymosInvoice(input: $input) {
        invoiceId
        status
        amount
        currency
        hostedCheckoutUrl
      }
    }
  `,
  contextValue: { paymos, userId: "usr_1", role: "merchant" },
  variableValues: {
    input: {
      amount: "29.00",
      currency: "USD",
      externalOrderId: "order-1042",
    },
  },
});

const safeResult = scrubGraphQLResult(rawResult);
```

### Registered GraphQL Schema Surface

- **Enums**: `PaymosInvoiceStatus`, `PaymosAssetCode`, `PaymosDepositNetwork`, `PaymosWithdrawalNetwork`, `PaymosPaymentChannelStatus`, `PaymosRefundMode`, `PaymosWithdrawalStatus`, `PaymosChannelDepositStatus`
- **Object Types**: `PaymosInvoice`, `PaymosInvoiceOrder`, `PaymosInvoicePayment`, `PaymosInvoiceTransfer`, `PaymosInvoiceProduct`, `PaymosInvoiceList`, `PaymosPaymentChannel`, `PaymosPaymentChannelNetwork`, `PaymosPaymentChannelToken`, `PaymosPaymentChannelList`, `PaymosChannelDeposit`, `PaymosChannelDepositBlockage`, `PaymosChannelDepositList`, `PaymosBalance`, `PaymosWithdrawal`, `PaymosWithdrawalList`, `PaymosRefund`, `PaymosRefundList`, `PaymosServerTime`, `PaymosProblem`, `PaymosProblemErrorItem`
- **Base Queries (6)**: `paymosServerTime`, `paymosInvoice`, `paymosInvoices`, `paymosPaymentChannel`, `paymosPaymentChannels`, `paymosPaymentChannelDeposits`
- **Opt-In Payout Queries (`enablePayouts: true`, 3)**: `paymosBalances`, `paymosWithdrawal`, `paymosWithdrawals`
- **Opt-In Refund Queries (`enableRefunds: true`, 2)**: `paymosRefund`, `paymosRefunds`
- **Base Mutations (4)**: `createPaymosInvoice`, `confirmPaymosInvoicePayment`, `cancelPaymosInvoice`, `createPaymosPaymentChannel`
- **Opt-In Payout Mutations (`enablePayouts: true`, 2)**: `createPaymosWithdrawal`, `cancelPaymosWithdrawal`
- **Opt-In Refund Mutation (`enableRefunds: true`, 1)**: `createPaymosRefund`

### Optional Pothos v4 Plugin Mode

```ts
import SchemaBuilder from "@pothos/core";
import {
  PAYMOS_POTHOS_PLUGIN_NAME,
  registerPaymosPlugin,
  type PaymosGraphQLContext,
} from "pothos-paymos";

registerPaymosPlugin(SchemaBuilder);

const builder = new SchemaBuilder<{ Context: PaymosGraphQLContext }>({
  plugins: [PAYMOS_POTHOS_PLUGIN_NAME as never],
});
```

---

## Receiving Webhooks

```ts
import { createServer } from "node:http";
import { createPaymosWebhookHandler } from "pothos-paymos";

const webhookHandler = createPaymosWebhookHandler({
  environment: "live", // or "sandbox"
  webhookSecret: process.env.PAYMOS_WEBHOOK_SECRET!,
  previousWebhookSecret: process.env.PAYMOS_WEBHOOK_SECRET_PREVIOUS,
  onInvoiceSettled: async (_event, invoice) => {
    // Runs only on verified, non-replayed, monotonic transitions to paid / paid_over
    console.log("Settled invoice:", invoice.invoice_id, invoice.status);
  },
});

createServer((req, res) => {
  if (req.url?.startsWith("/webhooks/paymos")) {
    void webhookHandler.handleNodeRequest(req, res);
    return;
  }
  res.writeHead(404).end();
}).listen(3000);
```

---

## Documentation & Links

- [Paymos Homepage](https://paymos.io)
- [Paymos Pricing](https://paymos.io/pricing)
- [Paymos Documentation Overview](https://paymos.io/docs/overview)
- [Paymos Server SDKs](https://paymos.io/docs/server-sdks)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Paymos Webhooks](https://paymos.io/docs/webhooks)
- [Webhook Verification Guide](https://paymos.io/docs/webhooks/verify)
- [Sandbox & Testing Guide](https://paymos.io/docs/testing)
- [RFC 9457 Error Codes](https://paymos.io/docs/errors/codes)

---

## Security

See [SECURITY.md](./SECURITY.md). Report vulnerabilities to **security@paymos.io**.

## License

MIT — see [LICENSE](./LICENSE).
