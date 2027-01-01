import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import * as esmExports from "../dist/esm/index.js";
import {
  buildCanonicalQuery,
  computeBodyHash,
  formatMinorAmount,
  getPaymosAssetClass,
  getPaymosNetworkChainId,
  isAssetCompatibleWithNetwork,
  isValidPaymosChainId,
  PAYMOS_API_BASE_URL,
  PAYMOS_ASSET_DECIMALS,
  PAYMOS_CRYPTO_ASSETS,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_DEPOSIT_ONLY_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_NETWORK_CHAIN_IDS,
  PAYMOS_PAYMENT_CHANNEL_STATUSES,
  PAYMOS_STABLECOINS,
  PAYMOS_TESTNET_CHAIN_IDS,
  PAYMOS_USER_AGENT,
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WITHDRAWAL_NETWORKS,
  PAYMOS_WITHDRAWAL_STATUSES,
  PaymosMerchantSigner,
  parseProblemDetails,
  signPaymosRequest,
  validateDestinationAddress,
  validatePaymosCheckoutUrl,
  verifyPaymosWebhook,
  verifyPaymosWebhookSignature,
} from "../dist/esm/index.js";

const require = createRequire(import.meta.url);
const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = join(__dirname, "..");
const CONTRACT_PATH = join(__dirname, "fixtures", "contract.json");
const CANONICAL_CONTRACT_SHA256 =
  "d1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975";

const contractText = readFileSync(CONTRACT_PATH, "utf8");
const contractNormalizedBytes = Buffer.from(contractText.replace(/\r\n/g, "\n"), "utf8");
const contract = JSON.parse(contractText);

function walkFiles(dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkFiles(full));
    else out.push(full);
  }
  return out;
}

describe("Canonical contract.json conformance & dual ESM/CJS hygiene", () => {
  it("pins contract.json SHA-256 byte-for-byte and canonical headers/UA", () => {
    const actualHash = createHash("sha256").update(contractNormalizedBytes).digest("hex");
    assert.equal(actualHash, CANONICAL_CONTRACT_SHA256);
    assert.equal(PAYMOS_API_BASE_URL, contract.base_url);
    assert.ok(PAYMOS_USER_AGENT.startsWith(contract.user_agent_prefix));
    assert.match(PAYMOS_USER_AGENT, /^paymos-pothos\/\d+\.\d+\.\d+$/);
  });

  it("passes post_signing canonical vector", () => {
    const v = contract.vectors.post_signing;
    assert.equal(computeBodyHash(v.body), v.body_sha256);
    const signed = signPaymosRequest({
      apiKey: v.api_key,
      apiSecret: v.api_secret,
      method: v.method,
      path: v.path,
      body: v.body,
      timestamp: Number(v.timestamp),
    });
    assert.equal(signed.signature, "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=");
    assert.equal(signed.signature, v.signature);
    assert.equal(signed.authorization, v.authorization);
    assert.equal(signed.headers["X-Request-Timestamp"], v.timestamp);
    assert.equal(signed.headers.Authorization, v.authorization);
  });

  it("passes post_empty_body_signing canonical vector (empty string body hash)", () => {
    const v = contract.vectors.post_empty_body_signing;
    assert.equal(computeBodyHash(v.body), "");
    const signer = new PaymosMerchantSigner({
      apiKey: v.api_key,
      apiSecret: v.api_secret,
    });
    const signed = signer.sign({
      method: v.method,
      path: v.path,
      body: "",
      timestamp: Number(v.timestamp),
    });
    assert.equal(signed.bodyHash, "");
    assert.equal(signed.signature, "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=");
    assert.equal(signed.signature, v.signature);
    assert.equal(signed.authorization, v.authorization);
  });

  it("passes get_query_signing canonical vector with RFC 3986 sorted repeated params", () => {
    const v = contract.vectors.get_query_signing;
    const canonical = buildCanonicalQuery([
      ["status", "paid_over"],
      ["project_id", "prj/a"],
      ["limit", "50"],
      ["status", "paid"],
    ]);
    assert.equal(canonical, v.query);
    const signed = signPaymosRequest({
      apiKey: v.api_key,
      apiSecret: v.api_secret,
      method: v.method,
      path: v.path,
      query: [
        ["status", "paid_over"],
        ["project_id", "prj/a"],
        ["limit", "50"],
        ["status", "paid"],
      ],
      timestamp: Number(v.timestamp),
    });
    assert.equal(signed.query, v.query);
    assert.equal(signed.signature, "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=");
    assert.equal(signed.signature, v.signature);
  });

  it("passes canonical webhook multi-v1 signature vector", () => {
    const v = contract.vectors.webhook;
    assert.ok(v.header.includes("8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"));
    const res = verifyPaymosWebhookSignature({
      secret: v.secret,
      signatureHeader: v.header,
      rawBody: v.raw_body,
      nowSeconds: v.now,
      toleranceSeconds: v.tolerance_seconds,
    });
    assert.equal(res.valid, true);
    assert.equal(res.timestamp, v.timestamp);
    assert.equal(res.matchedSecretIndex, 0);

    const verified = verifyPaymosWebhook({
      secret: v.secret,
      signatureHeader: v.header,
      rawBody: v.raw_body,
      nowSeconds: v.now,
      toleranceSeconds: v.tolerance_seconds,
    });
    assert.equal(verified.ok, true);
    assert.equal(verified.event.event_id, "evt_123");
    assert.equal(verified.event.event_type, "invoice.paid");
  });

  it("verifies all synthetic TON webhook vectors (raw, friendly, v1, v2)", () => {
    const ton = contract.vectors.ton_webhooks;
    assert.ok(ton.vectors.length >= 12);
    for (const vec of ton.vectors) {
      const verified = verifyPaymosWebhook({
        secret: ton.secret,
        signatureHeader: vec.header,
        rawBody: vec.raw_body,
        nowSeconds: ton.now,
        toleranceSeconds: 300,
      });
      assert.equal(verified.ok, true, `TON vector ${vec.name} failed`);
    }
  });

  it("enforces exact Paymos catalog invariants (4 stablecoins vs gold-backed XAUT, 13 deposit vs 11 withdrawal networks, chain IDs, addresses)", () => {
    assert.deepEqual([...PAYMOS_STABLECOINS], ["USDT", "USDC", "USD1", "DAI"]);
    assert.deepEqual([...PAYMOS_GOLD_BACKED_ASSETS], ["XAUT"]);
    assert.equal(PAYMOS_CRYPTO_ASSETS.length, 5);
    assert.equal(PAYMOS_ASSET_DECIMALS.USDT, 2);
    assert.equal(PAYMOS_ASSET_DECIMALS.XAUT, 6);
    assert.equal(getPaymosAssetClass("USDT"), "stablecoin");
    assert.equal(getPaymosAssetClass("XAUT"), "gold_backed");
    assert.equal(getPaymosAssetClass("USD"), "fiat");

    assert.equal(PAYMOS_DEPOSIT_NETWORKS.length, 13);
    assert.equal(PAYMOS_WITHDRAWAL_NETWORKS.length, 11);
    assert.deepEqual([...PAYMOS_DEPOSIT_ONLY_NETWORKS], ["NEAR", "SUI"]);
    assert.equal(PAYMOS_FIAT_CURRENCIES.length, 45);
    assert.equal(PAYMOS_INVOICE_STATUSES.length, 9);
    assert.equal(PAYMOS_WITHDRAWAL_STATUSES.length, 7);
    assert.equal(PAYMOS_PAYMENT_CHANNEL_STATUSES.length, 3);
    assert.equal(PAYMOS_WEBHOOK_EVENTS.length, 18);

    assert.equal(isAssetCompatibleWithNetwork("XAUT", "ERC20", "deposit"), true);
    assert.equal(isAssetCompatibleWithNetwork("XAUT", "TRC20", "deposit"), false);
    assert.equal(isAssetCompatibleWithNetwork("USDT", "NEAR", "deposit"), true);
    assert.equal(isAssetCompatibleWithNetwork("USDT", "NEAR", "withdrawal"), false);

    assert.equal(PAYMOS_NETWORK_CHAIN_IDS.TRC20, 728126428);
    assert.equal(getPaymosNetworkChainId("SOL"), -2);
    assert.equal(getPaymosNetworkChainId("TON"), -239);
    assert.equal(getPaymosNetworkChainId("NEAR"), -15);
    assert.equal(getPaymosNetworkChainId("SUI"), -21);
    assert.equal(PAYMOS_TESTNET_CHAIN_IDS.TON_TESTNET, -3);

    assert.equal(isValidPaymosChainId(728126428, { isTest: false }), true);
    assert.equal(isValidPaymosChainId(-239, { isTest: false }), true);
    assert.equal(isValidPaymosChainId(-3, { isTest: false }), false);
    assert.equal(isValidPaymosChainId(-3, { isTest: true }), true);
    assert.equal(isValidPaymosChainId(0, { isTest: true }), false);

    assert.equal(formatMinorAmount("12345", "USD"), "123.45");
    assert.equal(formatMinorAmount("500", "JPY"), "500");
    assert.equal(formatMinorAmount("1000", "BHD"), "1.000");
    assert.equal(formatMinorAmount("1234567", "XAUT"), "1.234567");

    // TRON Base58Check, EVM, SOL, TON destination address validation
    assert.equal(
      validateDestinationAddress("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "TRC20").valid,
      true,
    );
    assert.equal(
      validateDestinationAddress("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6u", "TRC20").valid,
      false,
    );
    assert.equal(
      validateDestinationAddress("0x742d35Cc6634C0532925a3b844Bc454e4438f44e", "ERC20").valid,
      true,
    );
    assert.equal(
      validateDestinationAddress("EQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqB2N", "TON").valid,
      true,
    );
    assert.equal(
      validateDestinationAddress("11111111111111111111111111111111", "SOL").valid,
      true,
    );
  });

  it("enforces strict fail-closed Hosted Checkout URL allowlist bound to invoice_id", () => {
    assert.equal(
      validatePaymosCheckoutUrl("https://checkout.paymos.io/invoice/inv_123", "inv_123").valid,
      true,
    );
    assert.equal(
      validatePaymosCheckoutUrl("https://pay.paymos.io/i/inv_123", "inv_123").valid,
      true,
    );
    const badUrls = [
      "https://checkout.paymos.io/invoice/inv_other",
      "https://evil.example/invoice/inv_123",
      "http://checkout.paymos.io/invoice/inv_123",
      "javascript:alert(1)",
      "https://checkout.paymos.io:443/invoice/inv_123",
      "https://checkout.paymos.io/invoice/inv_123?next=https://evil.example",
      "https://checkout.paymos.io/invoice/inv_123#frag",
      "https://checkout.paymos.io/invoice/inv_123%2f..%2fadmin",
      "https://user@checkout.paymos.io/invoice/inv_123",
    ];
    for (const u of badUrls) {
      assert.equal(validatePaymosCheckoutUrl(u, "inv_123").valid, false, `Must reject ${u}`);
    }
  });

  it("parses RFC 9457 ProblemDetails and rejects forged type URIs", () => {
    const ok = parseProblemDetails(
      JSON.stringify({
        type: "https://paymos.io/docs/errors/codes#invalid_amount",
        title: "Bad Request",
        status: 400,
        detail: "Amount is invalid.",
        code: "invalid_amount",
      }),
    );
    assert.ok(ok !== null);
    assert.equal(ok.code, "invalid_amount");

    const badType = parseProblemDetails(
      JSON.stringify({
        type: "https://paymos.io:8443/docs/errors?leak=1",
        title: "Bad Request",
        status: 400,
        detail: "Bad.",
      }),
    );
    assert.equal(badType, null);
  });

  it("exports identical ESM and CJS APIs with zero @pothos/core or graphql imports in dist/", () => {
    const cjsExports = require("../dist/cjs/index.cjs");
    const esmKeys = Object.keys(esmExports).sort();
    const cjsKeys = Object.keys(cjsExports).sort();
    assert.deepEqual(cjsKeys, esmKeys);

    const distFiles = walkFiles(join(ROOT_DIR, "dist"));
    assert.equal(
      distFiles.filter((f) => f.endsWith(".map")).length,
      0,
      "No source/declaration maps allowed in dist/",
    );
    const peerRe = /\b(?:require\s*\(|from\s+|import\s*\(?)\s*["'](?:@pothos\/[^"']+|graphql)(?:\/|["'])/;
    for (const file of distFiles.filter(
      (f) => f.endsWith(".js") || f.endsWith(".cjs") || f.endsWith(".d.ts") || f.endsWith(".d.cts"),
    )) {
      const text = readFileSync(file, "utf8");
      assert.equal(peerRe.test(text), false, `Forbidden peer import in ${file}`);
    }
  });
});
