import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import http from "node:http";
import { join } from "node:path";
import { describe, it } from "node:test";
import {
  buildCanonicalQuery,
  createPaymosClient,
  createPaymosErrorFormatter,
  createPaymosWebhookHandler,
  InMemoryWebhookReplayStore,
  isValidCoupledNetworkChainId,
  normalizePaymentChannelDepositRecord,
  normalizePaymentChannelRecord,
  normalizePaymosPaymentInfo,
  PaymosGraphQLError,
  reconcilePaymosInvoiceEvent,
  redactObject,
  redactSecrets,
  registerPaymosSchema,
  sanitizePaymosInvoiceState,
  scrubGraphQLResult,
  validateCreateInvoiceInput,
  verifyPaymosWebhook,
  verifyPaymosWebhookSignature,
  verifyWebhookHttpRequest,
} from "../dist/esm/index.js";

const TEST_WEBHOOK_SECRET = ["whsec", "regression", "audit", "0123456789abcdef"].join("_");
const TEST_PK = ["pk", "live", "0123456789abcdef0123456789abcdef"].join("_");
const TEST_SK = ["sk", "live", "0123456789abcdef0123456789abcdef"].join("_");
const TEST_RK = ["rk", "live", "0123456789abcdef0123456789abcdef"].join("_");
const TEST_SHORT_SK = ["sk", "live", "SECRET999999"].join("_");

function signWebhookPayload(rawBody, secret, timestampSec) {
  const sig = createHmac("sha256", secret)
    .update(`${timestampSec}.${rawBody}`, "utf8")
    .digest("hex");
  return `t=${timestampSec},v1=${sig}`;
}

function createCapturingBuilder() {
  const objectTypes = new Map();
  const makeField = () => ({
    string: (cfg) => cfg,
    int: (cfg) => cfg,
    float: (cfg) => cfg,
    boolean: (cfg) => cfg,
    field: (cfg) => cfg,
    arg: {
      string: (cfg) => cfg,
      int: (cfg) => cfg,
      float: (cfg) => cfg,
      boolean: (cfg) => cfg,
    },
  });
  return {
    objectTypes,
    enumType: (name, cfg) => ({ name, cfg }),
    objectRef: (name) => ({
      name,
      implement(cfg) {
        const fields = typeof cfg.fields === "function" ? cfg.fields(makeField()) : {};
        objectTypes.set(name, fields);
        return { name, fields };
      },
    }),
    inputType: (name, cfg) => ({ name, cfg }),
    queryType: () => {},
    mutationType: () => {},
    queryFields: () => {},
    mutationFields: () => {},
  };
}

describe("Round-1 Hostile Audit Regressions (H1..H10, M1..M4, L1)", () => {
  it("[H1] scrubGraphQLResult & redactObject preserve PaymosPaymentChannelNetwork.tokens while redacting singular credential token keys", () => {
    const channelPayload = {
      data: {
        paymosPaymentChannel: {
          id: "ch_h1_1",
          status: "active",
          networks: [
            {
              network: "TRC20",
              status: "active",
              address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
              tokens: ["USDT", { symbol: "USDC", minimumDeposit: "5.00" }],
            },
          ],
        },
      },
      token: "should-be-redacted-1",
      access_token: "should-be-redacted-2",
      authToken: "should-be-redacted-3",
      refreshToken: "should-be-redacted-4",
      apiToken: "should-be-redacted-5",
      access_tokens: ["should-be-redacted-6"],
    };

    const scrubbed = scrubGraphQLResult(channelPayload);
    const network0 = scrubbed.data.paymosPaymentChannel.networks.at(0);
    assert.deepEqual(network0.tokens, ["USDT", { symbol: "USDC", minimumDeposit: "5.00" }]);
    assert.equal(scrubbed.token, "[REDACTED]");
    assert.equal(scrubbed.access_token, "[REDACTED]");
    assert.equal(scrubbed.authToken, "[REDACTED]");
    assert.equal(scrubbed.refreshToken, "[REDACTED]");
    assert.equal(scrubbed.apiToken, "[REDACTED]");
    assert.equal(scrubbed.access_tokens, "[REDACTED]");

    // Secrets embedded INSIDE tokens array values are still scrubbed!
    const poisoned = redactObject({
      tokens: ["USDT", TEST_SHORT_SK],
    });
    assert.deepEqual(poisoned.tokens, ["USDT", "[REDACTED]"]);
  });

  it("[H2] scrubGraphQLResult & redactSecrets preserve valid WGT_.abc123 and order-wgt_123 while still redacting smuggled secrets", () => {
    assert.equal(redactSecrets("WGT_.abc123"), "WGT_.abc123");
    assert.equal(redactSecrets("order-wgt_123"), "order-wgt_123");
    assert.equal(redactSecrets("wgt_123"), "wgt_123");

    const smuggled1 = redactSecrets("wgt_foo%20sk_live_SECRET99");
    assert.ok(!smuggled1.includes("sk_live_SECRET99"), `leaked: ${smuggled1}`);
    assert.ok(smuggled1.includes("[REDACTED]"));

    const smuggled2 = redactSecrets("WGT_\\u0073k_live_SECRET99");
    assert.ok(!smuggled2.includes("SECRET99"), `leaked: ${smuggled2}`);
    assert.ok(smuggled2.includes("[REDACTED]"));

    const gqlRes = scrubGraphQLResult({
      data: {
        paymosInvoice: {
          externalOrderId: "WGT_.abc123",
          altOrderId: "order-wgt_123",
          smuggled: "wgt_foo%20sk_live_SECRET99",
        },
      },
    });
    assert.equal(gqlRes.data.paymosInvoice.externalOrderId, "WGT_.abc123");
    assert.equal(gqlRes.data.paymosInvoice.altOrderId, "order-wgt_123");
    assert.ok(!gqlRes.data.paymosInvoice.smuggled.includes("SECRET99"));
  });

  it("[H3] query signer & list endpoints accept WGT_.abc123, order-wgt_123, wgt_123 while blocking real credentials", async () => {
    for (const validId of ["WGT_.abc123", "order-wgt_123", "wgt_123"]) {
      const qs = buildCanonicalQuery({ external_order_id: validId });
      assert.equal(qs, `?external_order_id=${encodeURIComponent(validId)}`);
    }

    for (const secretVal of [
      TEST_PK,
      TEST_SK,
      TEST_RK,
      TEST_WEBHOOK_SECRET,
      "wgt_foo%20sk_live_SECRET99",
      "Bearer SuperSecretToken999",
    ]) {
      assert.throws(() => buildCanonicalQuery({ external_order_id: secretVal }), RangeError);
    }

    // Exercise live loopback listInvoices, listWithdrawals, listPaymentChannels with widget IDs
    const seenUrls = [];
    const server = http.createServer((req, res) => {
      seenUrls.push(req.url);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ items: [], next_cursor: null }));
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    const baseUrl = `http://127.0.0.1:${addr.port}`;
    try {
      const client = createPaymosClient({
        apiKey: TEST_PK,
        apiSecret: TEST_SK,
        baseUrl,
        allowLoopbackHttp: true,
      });
      const payoutClient = createPaymosClient({
        apiKey: TEST_RK,
        apiSecret: TEST_SK,
        baseUrl,
        allowLoopbackHttp: true,
      });
      for (const id of ["WGT_.abc123", "order-wgt_123", "wgt_123"]) {
        await client.listInvoices({ external_order_id: id });
        await payoutClient.listWithdrawals({ external_order_id: id });
        await client.listPaymentChannels({ external_id: id });
      }
      assert.equal(seenUrls.length, 9);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it("[H4] POST /v1/invoices client_id has NO wgt_ ban while lowercase ^wgt_ remains strictly banned on external_order_id", () => {
    for (const cid of ["wgt_client_1", "WGT_client_1", "order-wgt_client_1"]) {
      const validated = validateCreateInvoiceInput({
        project_id: "prj_h4_1",
        amount: "25.00",
        currency: "USD",
        external_order_id: "WGT_.abc123",
        client_id: cid,
      });
      assert.equal(validated.client_id, cid);

      const sanitized = sanitizePaymosInvoiceState({
        invoice_id: "inv_h4_1",
        status: "awaiting_client",
        is_final: false,
        is_test: false,
        order: {
          amount: "25.00",
          currency: "USD",
          external_order_id: "order-wgt_123",
          client_id: cid,
        },
      });
      assert.equal(sanitized.order?.client_id, cid);
    }

    // Real secrets in client_id MUST still be rejected
    assert.throws(
      () =>
        validateCreateInvoiceInput({
          project_id: "prj_h4_1",
          amount: "25.00",
          currency: "USD",
          client_id: "wgt_foo%20sk_live_SECRET99",
        }),
      RangeError,
    );

    // Lowercase ^wgt_ on POST /v1/invoices external_order_id MUST remain blocked
    assert.throws(
      () =>
        validateCreateInvoiceInput({
          project_id: "prj_h4_1",
          amount: "25.00",
          currency: "USD",
          external_order_id: "wgt_123",
        }),
      RangeError,
    );
  });

  it("[H5] normalizePaymentChannelRecord rejects invalid network status and any populated address/minimum_deposit while provisioning", () => {
    const baseChannel = {
      id: "ch_h5_1",
      project_id: "prj_1",
      external_id: "user_1",
      status: "provisioning",
      is_accepting_payments: false,
      is_fully_provisioned: false,
      is_test: false,
      applied_fee_percent: 1.0,
      customer_fee_percent: 0.0,
      created_at: 1_750_000_000,
      updated_at: 1_750_000_000,
      networks: [
        {
          network: "TRC20",
          tokens: [{ symbol: "USDT" }],
        },
      ],
    };

    // Valid provisioning channel (omitted address & minimum_deposit)
    const ok = normalizePaymentChannelRecord(baseChannel, false);
    assert.equal(ok.status, "provisioning");
    assert.equal(ok.networks.at(0)?.status, "provisioning");

    // Invalid network status MUST fail
    assert.throws(
      () =>
        normalizePaymentChannelRecord(
          {
            ...baseChannel,
            status: "active",
            networks: [{ network: "TRC20", status: "pending_magic", tokens: [{ symbol: "USDT" }] }],
          },
          false,
        ),
      RangeError,
    );

    // Populated top-level address on provisioning MUST fail
    assert.throws(
      () =>
        normalizePaymentChannelRecord(
          {
            ...baseChannel,
            address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
          },
          false,
        ),
      RangeError,
    );

    // Populated top-level minimum_deposit on provisioning MUST fail
    assert.throws(
      () =>
        normalizePaymentChannelRecord(
          {
            ...baseChannel,
            minimum_deposit: "5.00",
          },
          false,
        ),
      RangeError,
    );

    // Populated network address while top-level is provisioning (network status omitted) MUST fail
    assert.throws(
      () =>
        normalizePaymentChannelRecord(
          {
            ...baseChannel,
            networks: [
              {
                network: "TRC20",
                address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
                tokens: [{ symbol: "USDT" }],
              },
            ],
          },
          false,
        ),
      RangeError,
    );

    // Populated network address when top-level is active but network status is provisioning MUST fail
    assert.throws(
      () =>
        normalizePaymentChannelRecord(
          {
            ...baseChannel,
            status: "active",
            networks: [
              {
                network: "TRC20",
                status: "provisioning",
                address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
                tokens: [{ symbol: "USDT" }],
              },
            ],
          },
          false,
        ),
      RangeError,
    );

    // Populated network minimum_deposit while provisioning MUST fail ([R2-L1])
    assert.throws(
      () =>
        normalizePaymentChannelRecord(
          {
            ...baseChannel,
            networks: [
              {
                network: "TRC20",
                minimum_deposit: "5.00",
                tokens: [{ symbol: "USDT" }],
              },
            ],
          },
          false,
        ),
      RangeError,
    );

    // Populated network minimum_deposit when top-level is active but network status is provisioning MUST fail ([R2-L1])
    assert.throws(
      () =>
        normalizePaymentChannelRecord(
          {
            ...baseChannel,
            status: "active",
            networks: [
              {
                network: "TRC20",
                status: "provisioning",
                minimum_deposit: "5.00",
                tokens: [{ symbol: "USDT" }],
              },
            ],
          },
          false,
        ),
      RangeError,
    );

    // Populated token minimum_deposit while provisioning MUST fail
    assert.throws(
      () =>
        normalizePaymentChannelRecord(
          {
            ...baseChannel,
            networks: [
              {
                network: "TRC20",
                tokens: [{ symbol: "USDT", minimum_deposit: "5.00" }],
              },
            ],
          },
          false,
        ),
      RangeError,
    );
  });

  it("[H6] enforces strict integer coupled (network, chain_id) and rejects string chain_id & live TON_TESTNET across payment, deposits, and webhooks", async () => {
    assert.equal(isValidCoupledNetworkChainId("TRC20", 728126428, { isTest: false }), true);
    assert.equal(isValidCoupledNetworkChainId("TON", -239, { isTest: false }), true);
    assert.equal(isValidCoupledNetworkChainId("TON", -3, { isTest: false }), false);
    assert.equal(isValidCoupledNetworkChainId("TON", -3, { isTest: true }), true);
    assert.equal(isValidCoupledNetworkChainId("TON_TESTNET", -3, { isTest: false }), false);
    assert.equal(isValidCoupledNetworkChainId("TON_TESTNET", -3, { isTest: true }), true);
    assert.equal(isValidCoupledNetworkChainId("TRC20", 1, { isTest: false }), false);
    assert.equal(isValidCoupledNetworkChainId("ERC20", 728126428, { isTest: false }), false);
    assert.equal(isValidCoupledNetworkChainId("TON", "-3", { isTest: true }), false);
    assert.equal(isValidCoupledNetworkChainId("ERC20", "1", { isTest: false }), false);
    assert.equal(isValidCoupledNetworkChainId("ERC20", 1.5, { isTest: false }), false);

    // normalizePaymosPaymentInfo
    assert.throws(
      () => normalizePaymosPaymentInfo({ network: "TON", chain_id: "-3" }, true),
      /strict integer/i,
    );
    assert.throws(
      () => normalizePaymosPaymentInfo({ network: "TON", chain_id: -3 }, false),
      /rejected on live/i,
    );
    assert.throws(
      () => normalizePaymosPaymentInfo({ network: "TRC20", chain_id: 1 }, false),
      /does not match/i,
    );
    const validTonTest = normalizePaymosPaymentInfo({ network: "TON", chain_id: -3 }, true);
    assert.equal(validTonTest?.chain_id, -3);

    // normalizePaymentChannelDepositRecord
    const baseDeposit = {
      id: "dep_h6_1",
      status: "confirmed",
      is_test: false,
      currency: "USDT",
      network: "TRC20",
      gross: "100.00",
      chain_id: 728126428,
      created_at: 1_750_000_000,
    };
    assert.equal(normalizePaymentChannelDepositRecord(baseDeposit, false).chain_id, 728126428);
    assert.throws(
      () => normalizePaymentChannelDepositRecord({ ...baseDeposit, chain_id: "728126428" }, false),
      RangeError,
    );
    assert.throws(
      () => normalizePaymentChannelDepositRecord({ ...baseDeposit, chain_id: 1 }, false),
      RangeError,
    );
    assert.throws(
      () =>
        normalizePaymentChannelDepositRecord(
          { ...baseDeposit, network: "TON", chain_id: -3 },
          false,
        ),
      RangeError,
    );

    // Webhook handler rejects mismatched (network, chain_id), string chain_id, and live TON_TESTNET
    const nowSec = 1_750_000_100;
    const handler = createPaymosWebhookHandler({
      environment: "live",
      webhookSecret: TEST_WEBHOOK_SECRET,
      nowSeconds: () => nowSec,
    });
    const badPayloads = [
      {
        event_id: "evt_h6_mismatch",
        event_type: "invoice.paid",
        version: 1,
        occurred_at: nowSec,
        data: {
          invoice_id: "inv_h6_1",
          status: "paid",
          is_final: true,
          is_test: false,
          payment: { network: "TRC20", chain_id: 1, currency: "USDT" },
        },
      },
      {
        event_id: "evt_h6_str",
        event_type: "invoice.paid",
        version: 1,
        occurred_at: nowSec,
        data: {
          invoice_id: "inv_h6_2",
          status: "paid",
          is_final: true,
          is_test: false,
          payment: { network: "TON", chain_id: "-3", currency: "USDT" },
        },
      },
      {
        event_id: "evt_h6_deposit_mismatch",
        event_type: "payment_channel.deposit.confirmed",
        version: 1,
        occurred_at: nowSec,
        data: {
          deposit_id: "dep_h6_bad",
          channel_id: "ch_h6_1",
          status: "confirmed",
          is_final: true,
          is_test: false,
          network: "ERC20",
          chain_id: 728126428,
          currency: "USDT",
          gross: "10.00",
        },
      },
    ];
    for (const payload of badPayloads) {
      const body = JSON.stringify(payload);
      const res = await handler.handleRequest({
        method: "POST",
        url: "/webhooks/paymos",
        headers: {
          "content-type": "application/json",
          "x-webhook-signature": signWebhookPayload(body, TEST_WEBHOOK_SECRET, nowSec),
        },
        body,
      });
      assert.equal(res.status, 400, `expected 400 for ${payload.event_id}, got ${res.status}`);
      assert.equal(JSON.parse(res.body).code, "invalid_chain_id");
    }
  });

  it("[H7] invoice.paid_late validates data.order and data.payment even when existing !== undefined", () => {
    const existing = sanitizePaymosInvoiceState({
      invoice_id: "inv_h7_1",
      status: "expired",
      is_final: true,
      is_test: false,
      expires_at: 1_750_000_000,
      updated_at: 1_750_000_050,
      last_occurred_at: 1_750_000_050,
    });

    // Invalid data.payment (mismatched chain_id) with existing !== undefined MUST throw
    assert.throws(() =>
      reconcilePaymosInvoiceEvent(existing, {
        event_id: "evt_h7_bad_pay",
        event_type: "invoice.paid_late",
        occurred_at: 1_750_000_200,
        data: {
          invoice_id: "inv_h7_1",
          status: "expired",
          is_final: true,
          is_test: false,
          paid_late_at: 1_750_000_200,
          payment: { network: "TRC20", chain_id: 1, currency: "USDT" },
        },
      }),
    );

    // Invalid data.payment (string chain_id) with existing !== undefined MUST throw
    assert.throws(() =>
      reconcilePaymosInvoiceEvent(existing, {
        event_id: "evt_h7_str_chain",
        event_type: "invoice.paid_late",
        occurred_at: 1_750_000_200,
        data: {
          invoice_id: "inv_h7_1",
          status: "expired",
          is_final: true,
          is_test: false,
          paid_late_at: 1_750_000_200,
          payment: { network: "TON", chain_id: "-3", currency: "USDT" },
        },
      }),
    );

    // Invalid data.order (bad currency) with existing !== undefined MUST throw
    assert.throws(() =>
      reconcilePaymosInvoiceEvent(existing, {
        event_id: "evt_h7_bad_order",
        event_type: "invoice.paid_late",
        occurred_at: 1_750_000_200,
        data: {
          invoice_id: "inv_h7_1",
          status: "expired",
          is_final: true,
          is_test: false,
          paid_late_at: 1_750_000_200,
          order: { amount: "10.00", currency: "NOTACURRENCY" },
        },
      }),
    );

    // Valid data.order + data.payment with existing !== undefined succeeds cleanly
    const res = reconcilePaymosInvoiceEvent(existing, {
      event_id: "evt_h7_ok",
      event_type: "invoice.paid_late",
      occurred_at: 1_750_000_200,
      data: {
        invoice_id: "inv_h7_1",
        status: "expired",
        is_final: true,
        is_test: false,
        paid_late_at: 1_750_000_200,
        order: { amount: "10.00", currency: "USD", external_order_id: "wgt_legacy_1" },
        payment: { network: "TRC20", chain_id: 728126428, currency: "USDT" },
      },
    });
    assert.equal(res.applied, true);
    assert.equal(res.invoice.paid_late_at, 1_750_000_200);
  });

  it("[H8] createPaymosErrorFormatter strips nested/case-variant debug keys, omits paymosProblem when disabled, masks 1-arg INTERNAL_SERVER_ERROR, and handles diamond DAGs in O(V+E)", () => {
    const formatterNoProblem = createPaymosErrorFormatter({
      includeProblemExtension: false,
    });

    // Nested & case-variant stack/exception/cause + pre-existing paymosProblem + 1-arg INTERNAL_SERVER_ERROR
    const formatted1 = formatterNoProblem({
      message: "SQL syntax leak near password=supersecret",
      extensions: {
        code: "INTERNAL_SERVER_ERROR",
        StackTrace: ["at top.ts:1"],
        paymosProblem: { type: "https://evil.com:8443/err?leak=1", title: "old", status: 500 },
        meta: {
          Stack: "at nested.ts:2",
          Exception: { inner: "secret" },
          deep: {
            OriginalError: "secret",
            Cause: "secret",
            safeKey: "kept",
          },
        },
      },
    });
    assert.equal(formatted1.message, "Internal server error.");
    assert.equal(formatted1.extensions?.status, 500);
    assert.equal("paymosProblem" in (formatted1.extensions ?? {}), false);
    assert.equal("StackTrace" in (formatted1.extensions ?? {}), false);
    const meta = formatted1.extensions?.meta;
    assert.equal("Stack" in meta, false);
    assert.equal("Exception" in meta, false);
    assert.equal("OriginalError" in meta.deep, false);
    assert.equal("Cause" in meta.deep, false);
    assert.equal(meta.deep.safeKey, "kept");

    // Known PaymosGraphQLError with includeProblemExtension: false also strips paymosProblem
    const knownErr = new PaymosGraphQLError({
      status: 400,
      code: "validation_error",
      title: "Bad Request",
      detail: "Invalid amount.",
    });
    const formatted2 = formatterNoProblem(
      {
        message: "Invalid amount.",
        extensions: { paymosProblem: { type: "about:blank", title: "x", status: 400 } },
      },
      knownErr,
    );
    assert.equal("paymosProblem" in (formatted2.extensions ?? {}), false);

    // Diamond DAG inside extensions stays O(V+E)
    let dag = { leaf: "ok", StackTrace: "strip-me" };
    for (let i = 0; i < 24; i += 1) {
      dag = { a: dag, b: dag };
    }
    const t0 = performance.now();
    const formattedDag = formatterNoProblem({
      message: "GraphQL syntax error",
      extensions: { code: "BAD_USER_INPUT", dag },
    });
    const elapsed = performance.now() - t0;
    assert.ok(elapsed < 100, `Diamond DAG took ${elapsed.toFixed(1)}ms`);
    assert.ok(formattedDag.extensions?.dag);
  });

  it("[H9] redactor closes all 4 Round-1 bypasses (non-SGR CSI re-fuse, multi-quoted Bearer, HMAC-SHA256 params, unquoted }/]) in O(N)", () => {
    // H9.1: Re-fused 2-byte ESC with non-SGR CSI inner
    const r1a = redactSecrets("sk_te\x1b\x1b[KMst_SECRET99");
    const r1b = redactSecrets("sk_te\x1b\x1b[2JMst_SECRET99");
    const r1c = redactSecrets("sk_te\x1b\x1b[0 qMst_SECRET99");
    assert.equal(r1a, "[REDACTED]");
    assert.equal(r1b, "[REDACTED]");
    assert.equal(r1c, "[REDACTED]");

    // H9.2: Unprefixed multi-quoted Bearer / Basic / Token
    for (const scheme of ["Bearer", "Basic", "Token"]) {
      const out = redactSecrets(`${scheme} "SECRET1", "SECRET2"`);
      assert.ok(!out.includes("SECRET1") && !out.includes("SECRET2"), `${scheme} leaked: ${out}`);
    }
    const okThenSecret = redactSecrets('Bearer "ok", "SECRET2"');
    assert.ok(!okThenSecret.includes("SECRET2"), `leaked: ${okThenSecret}`);
    // Preserve JSON sibling & WWW-Authenticate Zero-FP
    const jsonSibling = '{"msg":"Bearer \\"ok\\"","id":"public-order-456"}';
    assert.equal(redactSecrets(jsonSibling), jsonSibling);
    const wwwBearer = 'WWW-Authenticate: Bearer realm="Paymos", error="invalid_token"';
    assert.equal(redactSecrets(wwwBearer), wwwBearer);

    // H9.3: Unprefixed HMAC-SHA256 auth-param (with WWW-Authenticate Zero-FP)
    const hmacOut = redactSecrets('HMAC-SHA256 sig="SECRET99"');
    assert.ok(!hmacOut.includes("SECRET99"), `HMAC leaked: ${hmacOut}`);
    const wwwHmac = 'WWW-Authenticate: HMAC-SHA256 realm="Paymos"';
    assert.equal(redactSecrets(wwwHmac), wwwHmac);

    // H9.4: Unquoted } and ] inside Authorization: CustomScheme before second scheme
    const braceOut = redactSecrets('Authorization: CustomScheme a}b, Basic realm="SECRET99"');
    assert.ok(!braceOut.includes("SECRET99"), `brace leaked: ${braceOut}`);
    const bracketOut = redactSecrets('Authorization: CustomScheme a]b, Basic realm="SECRET99"');
    assert.ok(!bracketOut.includes("SECRET99"), `bracket leaked: ${bracketOut}`);
    // Enclosing {Authorization: ...} still closes at matching } (Zero-FP!)
    const enclosedFp = '{Authorization: CustomScheme x} WWW-Authenticate: Basic realm="Paymos"';
    assert.equal(redactSecrets(enclosedFp), enclosedFp);

    // O(N) scaling check at N=8000
    const adv = "Bearer " + '"ab", '.repeat(1300) + '"SECRET99"';
    const t0 = performance.now();
    const advOut = redactSecrets(adv);
    const ms = performance.now() - t0;
    assert.ok(!advOut.includes("SECRET99"));
    assert.ok(ms < 50, `Expected linear O(N) < 50ms, took ${ms.toFixed(2)}ms`);
  });

  it("[H10] InMemoryWebhookReplayStore uses binary min-heap TTL eviction for out-of-order nowSeconds", async () => {
    const store = new InMemoryWebhookReplayStore({
      maxEntries: 10,
      leaseTtlSeconds: 300,
      ttlSeconds: 600,
    });

    // Out-of-order in-flight leases: evt_a expires at 2300, evt_b expires at 1300
    const a1 = await store.begin("evt_a", 2_000);
    assert.equal(a1.status, "acquired");
    const b1 = await store.begin("evt_b", 1_000);
    assert.equal(b1.status, "acquired");

    // At t=1500, evt_b (expires 1300) MUST be evicted and re-acquired, while evt_a (expires 2300) stays in-flight!
    const b2 = await store.begin("evt_b", 1_500);
    assert.equal(b2.status, "acquired");
    const a2 = await store.begin("evt_a", 1_500);
    assert.equal(a2.status, "in_flight");

    // Out-of-order completed entries: complete evt_a at t=2000 (expires 2600), evt_b at t=1100 (expires 1700)
    await store.complete("evt_a", a1.leaseToken, 2_000);
    await store.complete("evt_b", b2.leaseToken, 1_100);

    // At t=1800, evt_b (expires 1700) MUST be evicted while evt_a (expires 2600) remains processed!
    const aDup = await store.begin("evt_a", 1_800);
    assert.equal(aDup.status, "processed");
    const bReacq = await store.begin("evt_b", 1_800);
    assert.equal(bReacq.status, "acquired");
  });

  it("[M1] handleRequest() & verifyWebhookHttpRequest() enforce 405 -> 413 -> 415 -> 400 ordering", async () => {
    const nowSec = 1_750_000_000;
    const body = "{}";

    // POST to invalid URL (%ZZ) with bad Content-Type MUST return 415 BEFORE 400
    const res1 = verifyWebhookHttpRequest({
      method: "POST",
      url: "/webhooks/%ZZ",
      headers: { "content-type": "text/plain" },
      rawBody: body,
      secret: TEST_WEBHOOK_SECRET,
      nowSeconds: nowSec,
    });
    assert.equal(res1.ok, false);
    assert.equal(res1.response.status, 415);

    // Oversized Content-Length with bad Content-Type and bad URL MUST return 413 BEFORE 415/400
    const res2 = verifyWebhookHttpRequest({
      method: "POST",
      url: "/webhooks/%ZZ",
      headers: {
        "content-type": "text/plain",
        "content-length": String(2 * 1024 * 1024),
      },
      rawBody: body,
      secret: TEST_WEBHOOK_SECRET,
      nowSeconds: nowSec,
    });
    assert.equal(res2.ok, false);
    assert.equal(res2.response.status, 413);

    // Non-POST with oversized Content-Length and bad Content-Type MUST return 405 BEFORE 413/415/400
    const res3 = verifyWebhookHttpRequest({
      method: "GET",
      url: "/webhooks/%ZZ",
      headers: {
        "content-type": "text/plain",
        "content-length": String(2 * 1024 * 1024),
      },
      rawBody: body,
      secret: TEST_WEBHOOK_SECRET,
      nowSeconds: nowSec,
    });
    assert.equal(res3.ok, false);
    assert.equal(res3.response.status, 405);

    // handleRequest() also enforces 415 before 400 on %ZZ path
    const handler = createPaymosWebhookHandler({
      environment: "live",
      webhookSecret: TEST_WEBHOOK_SECRET,
      nowSeconds: () => nowSec,
    });
    const res4 = await handler.handleRequest({
      method: "POST",
      url: "/webhooks/%ZZ",
      headers: { "content-type": "text/plain" },
      body,
    });
    assert.equal(res4.status, 415);
  });

  it("[M2] PaymosProblem.type resolver & createPaymosErrorFormatter reject forged problem type URIs to about:blank", () => {
    const builder = createCapturingBuilder();
    registerPaymosSchema(builder, { authorize: () => true });
    const problemFields = builder.objectTypes.get("PaymosProblem");
    assert.ok(problemFields?.type?.resolve);

    assert.equal(
      problemFields.type.resolve({ type: "https://evil.com:8443/err?leak=1" }),
      "about:blank",
    );
    assert.equal(
      problemFields.type.resolve({ type: "https://docs.paymos.io/errors/invalid_amount" }),
      "https://docs.paymos.io/errors/invalid_amount",
    );

    // Also via createPaymosErrorFormatter when extensions.paymosProblem already has a forged URI
    const formatter = createPaymosErrorFormatter({ includeProblemExtension: true });
    const formatted = formatter({
      message: "Bad input",
      extensions: {
        code: "BAD_USER_INPUT",
        paymosProblem: {
          type: "https://evil.com:8443/err?leak=1",
          title: "Bad Request",
          status: 400,
          detail: "Invalid input.",
          code: "bad_request",
        },
      },
    });
    assert.equal(formatted.extensions?.paymosProblem?.type, "about:blank");
  });

  it("[M3] nowSec alias works across verifyPaymosWebhookSignature, verifyPaymosWebhook, verifyWebhookHttpRequest, and createPaymosWebhookHandler", async () => {
    const fixedNow = 1_750_000_500;
    const payload = JSON.stringify({
      event_id: "evt_m3_1",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: fixedNow,
      data: {
        invoice_id: "inv_m3_1",
        status: "paid",
        is_final: true,
        is_test: false,
      },
    });
    const header = signWebhookPayload(payload, TEST_WEBHOOK_SECRET, fixedNow);

    const sigRes = verifyPaymosWebhookSignature({
      rawBody: payload,
      signatureHeader: header,
      secret: TEST_WEBHOOK_SECRET,
      nowSec: fixedNow + 10,
      toleranceSeconds: 300,
    });
    assert.equal(sigRes.valid, true);

    const sigExpired = verifyPaymosWebhookSignature({
      rawBody: payload,
      signatureHeader: header,
      secret: TEST_WEBHOOK_SECRET,
      nowSec: fixedNow + 1_000,
      toleranceSeconds: 300,
    });
    assert.equal(sigExpired.valid, false);

    const verifyRes = verifyPaymosWebhook({
      rawBody: payload,
      signatureHeader: header,
      secret: TEST_WEBHOOK_SECRET,
      nowSec: fixedNow + 10,
      toleranceSeconds: 300,
    });
    assert.equal(verifyRes.ok, true);

    const verifyExpired = verifyPaymosWebhook({
      rawBody: payload,
      signatureHeader: header,
      secret: TEST_WEBHOOK_SECRET,
      nowSec: fixedNow + 1_000,
      toleranceSeconds: 300,
    });
    assert.equal(verifyExpired.ok, false);

    const httpRes = verifyWebhookHttpRequest({
      method: "POST",
      url: "/webhooks/paymos",
      headers: {
        "content-type": "application/json",
        "x-webhook-signature": header,
      },
      rawBody: payload,
      secret: TEST_WEBHOOK_SECRET,
      nowSec: fixedNow + 10,
      toleranceSeconds: 300,
    });
    assert.equal(httpRes.ok, true);

    const httpExpired = verifyWebhookHttpRequest({
      method: "POST",
      url: "/webhooks/paymos",
      headers: {
        "content-type": "application/json",
        "x-webhook-signature": header,
      },
      rawBody: payload,
      secret: TEST_WEBHOOK_SECRET,
      nowSec: fixedNow + 1_000,
      toleranceSeconds: 300,
    });
    assert.equal(httpExpired.ok, false);
    assert.equal(httpExpired.response.status, 401);

    const handler = createPaymosWebhookHandler({
      environment: "live",
      webhookSecret: TEST_WEBHOOK_SECRET,
      nowSec: () => fixedNow + 10,
      toleranceSeconds: 300,
    });
    const handleRes = await handler.handleRequest({
      method: "POST",
      url: "/webhooks/paymos",
      headers: {
        "content-type": "application/json",
        "x-webhook-signature": header,
      },
      body: payload,
    });
    assert.equal(handleRes.status, 200, `unexpected status ${handleRes.status}: ${handleRes.body}`);

    const expiredHandler = createPaymosWebhookHandler({
      environment: "live",
      webhookSecret: TEST_WEBHOOK_SECRET,
      nowSec: () => fixedNow + 1_000,
      toleranceSeconds: 300,
    });
    const expiredHandleRes = await expiredHandler.handleRequest({
      method: "POST",
      url: "/webhooks/paymos",
      headers: {
        "content-type": "application/json",
        "x-webhook-signature": header,
      },
      body: payload,
    });
    assert.equal(expiredHandleRes.status, 401);
  });

  it("[M4 / R2-H1] redactor avoids mid-sentence authorization: false positives while redacting all log-prefixed Authorization headers in O(N)", () => {
    const prose1 = 'The authorization: check passed for Basic realm="Paymos".';
    assert.equal(redactSecrets(prose1), prose1);

    const prose2 = 'User authorization: granted for Basic realm="Paymos". Next event logged.';
    assert.equal(redactSecrets(prose2), prose2);

    const prose3 = "Please read the authorization: guide for OAuth flows.";
    assert.equal(redactSecrets(prose3), prose3);

    // Prose followed on the SAME line by a real Authorization header MUST still redact the real header
    const proseThenReal =
      'Please read the authorization: guide for OAuth flows. Authorization: Basic realm="SECRET99"';
    const proseThenRealOut = redactSecrets(proseThenReal);
    assert.ok(proseThenRealOut.includes("guide for OAuth flows."));
    assert.ok(!proseThenRealOut.includes("SECRET99"), `leaked: ${proseThenRealOut}`);

    // All 8 Round-2 log-prefixed Authorization headers MUST redact completely
    const logPrefixedCases = [
      ['[ERROR] Authorization: Basic realm="SECRET99"', "SECRET99"],
      ['[ERROR] Authorization: Basic "ok"', '"ok"'],
      ["[WARN] Authorization: Digest deadbeef1234", "deadbeef1234"],
      ["[WARN] Authorization: OAuth my_oauth_secret_99", "my_oauth_secret_99"],
      ['Request failed: Authorization: Basic realm="SECRET99"', "SECRET99"],
      ['Request failed: Authorization: Basic "ok"', '"ok"'],
      ['2026-12-20T12:00:00Z Authorization: Basic realm="SECRET99"', "SECRET99"],
      ['Header - Authorization: Basic realm="SECRET99"', "SECRET99"],
    ];
    for (const [sample, forbidden] of logPrefixedCases) {
      const out = redactSecrets(sample);
      assert.ok(!out.includes(forbidden), `Log-prefixed header leaked (${sample}) => ${out}`);
    }

    // Real Authorization headers at start of line, after header/JSON delimiter, and multi-scheme custom headers MUST redact
    const real1 = 'Authorization: Basic realm="SECRET99"';
    assert.ok(!redactSecrets(real1).includes("SECRET99"));
    const real2 = 'X-Trace: 1\r\nAuthorization: Basic realm="SECRET99"';
    assert.ok(!redactSecrets(real2).includes("SECRET99"));
    const real3 = '{"authorization": "Basic realm=\\"SECRET99\\""}';
    assert.ok(!redactSecrets(real3).includes("SECRET99"));
    const real4 = 'headers: {Authorization: Basic realm="SECRET99"}';
    assert.ok(!redactSecrets(real4).includes("SECRET99"));
    const real5 = 'Authorization: CustomScheme a}b , Basic realm="SECRET99"';
    assert.ok(!redactSecrets(real5).includes("SECRET99"));

    // [R3-L1] JSON-string-wrapped Authorization with mid-token } / ] MUST redact, while real outer } stays Zero-FP
    const jsonWrappedBrace =
      '{"msg":"Authorization: CustomScheme a}b, Basic realm=\\"SECRET99\\""}';
    const jsonWrappedBraceOut = redactSecrets(jsonWrappedBrace);
    assert.ok(!jsonWrappedBraceOut.includes("SECRET99"), `leaked: ${jsonWrappedBraceOut}`);

    const jsonWrappedBracket =
      '[{"log":"[ERROR] Authorization: CustomScheme a]b, Basic realm=\\"SECRET99\\""}]';
    const jsonWrappedBracketOut = redactSecrets(jsonWrappedBracket);
    assert.ok(!jsonWrappedBracketOut.includes("SECRET99"), `leaked: ${jsonWrappedBracketOut}`);

    // Outer structural } after Authorization closes active header -> sibling Basic realm="Paymos" stays Zero-FP
    const outerBraceFp = '{Authorization: Basic x}, Basic realm="Paymos"';
    assert.equal(redactSecrets(outerBraceFp), outerBraceFp);

    // JSON string ending with empty Authorization: closes cleanly so sibling key stays Zero-FP
    const jsonEmptyAuthFp = '{"msg":"Authorization: ","other":"Basic realm=\\"Paymos\\""}';
    assert.equal(redactSecrets(jsonEmptyAuthFp), jsonEmptyAuthFp);
  });

  it("[L1] src/ contains zero leftover grammY / bot.api references", () => {
    const srcDir = join(process.cwd(), "src");
    for (const file of readdirSync(srcDir)) {
      if (!file.endsWith(".ts")) continue;
      const content = readFileSync(join(srcDir, file), "utf8");
      assert.equal(/grammy|bot\.api/i.test(content), false, `Leftover reference in src/${file}`);
    }
  });

  it("[C1] registerPaymosSchema fails closed without authorize, hides refunds/payouts by default, and rejects unauthorized resolvers before upstream calls", async () => {
    assert.throws(() => registerPaymosSchema(createCapturingBuilder()), TypeError);
    assert.throws(() => registerPaymosSchema(createCapturingBuilder(), {}), TypeError);

    const capturedQueries = new Map();
    const capturedMutations = new Map();
    const baseBuilder = createCapturingBuilder();
    const builder = {
      ...baseBuilder,
      queryFields: (cb) => {
        const makeArg = Object.assign((cfg) => cfg, {
          string: (cfg) => cfg,
          int: (cfg) => cfg,
          float: (cfg) => cfg,
          boolean: (cfg) => cfg,
        });
        const fields = cb({
          arg: makeArg,
          string: (cfg) => cfg,
          int: (cfg) => cfg,
          float: (cfg) => cfg,
          boolean: (cfg) => cfg,
          field: (cfg) => cfg,
        });
        for (const [k, v] of Object.entries(fields)) capturedQueries.set(k, v);
      },
      mutationFields: (cb) => {
        const makeArg = Object.assign((cfg) => cfg, {
          string: (cfg) => cfg,
          int: (cfg) => cfg,
          float: (cfg) => cfg,
          boolean: (cfg) => cfg,
        });
        const fields = cb({
          arg: makeArg,
          string: (cfg) => cfg,
          int: (cfg) => cfg,
          float: (cfg) => cfg,
          boolean: (cfg) => cfg,
          field: (cfg) => cfg,
        });
        for (const [k, v] of Object.entries(fields)) capturedMutations.set(k, v);
      },
    };

    // Mutating options.authorize post-registration MUST NOT bypass the captured authorize hook
    const opts = {
      authorize: () => false,
    };
    registerPaymosSchema(builder, opts);
    opts.authorize = undefined;

    assert.equal(capturedQueries.has("paymosRefund"), false);
    assert.equal(capturedQueries.has("paymosBalances"), false);
    assert.equal(capturedMutations.has("createPaymosRefund"), false);
    assert.equal(capturedMutations.has("createPaymosWithdrawal"), false);

    await assert.rejects(
      () => capturedQueries.get("paymosServerTime").resolve({}, {}, {}),
      (err) =>
        err instanceof PaymosGraphQLError &&
        err.extensions.status === 403 &&
        err.extensions.code === "forbidden",
    );
  });
});
