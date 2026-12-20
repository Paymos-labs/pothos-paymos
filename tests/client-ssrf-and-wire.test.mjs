import assert from "node:assert/strict";
import { createServer } from "node:http";
import { describe, it } from "node:test";

import {
  createPaymosServerClient,
  isCanonicalLoopbackIp,
  isPrivateOrDisallowedIp,
  normalizePaymentChannelDepositRecord,
  PaymosClient,
  PaymosHttpError,
  resolveAndPinHost,
  validateCreateInvoiceInput,
  validateCreatePaymentChannelInput,
  validateCreateRefundInput,
  validateCreateWithdrawalInput,
} from "../dist/esm/index.js";

const PK_TEST = ["pk", "test", "client_wire_key_01"].join("_");
const RK_TEST = ["rk", "test", "payout_wire_key_01"].join("_");
const SK_TEST = ["sk", "test", "client_wire_secret_01"].join("_");

describe("SSRF IPv4/IPv6 guard & DNS pinning", () => {
  it("uses allowlist-first IPv6 2000::/3 minus all 9 special subranges, full IPv4 denylist incl. 192.88.99.0/24, and rejects % zone IDs & bracketed IPv4", async () => {
    const blockedIps = [
      "127.0.0.1",
      "10.0.0.1",
      "100.64.0.1",
      "169.254.169.254",
      "172.16.0.1",
      "192.0.0.1",
      "192.0.2.1",
      "192.88.99.1",
      "192.168.1.1",
      "198.18.0.1",
      "198.51.100.1",
      "203.0.113.1",
      "224.0.0.1",
      "240.0.0.1",
      "::1",
      "fc00::1",
      "fe80::1",
      "::ffff:127.0.0.1",
      "64:ff9b::1.1.1.1",
      "100::1",
      "1000::1",
      "4000::1",
      "5f00::1",
      "e000::1",
      // All 9 special subranges inside 2000::/3
      "2001::1",
      "2001:2::1",
      "2001:3::1",
      "2001:10::1",
      "2001:20::1",
      "2001:30::1",
      "2001:db8::1",
      "2002::1",
      "3fff::1",
      // Zone IDs & bracketed IPv4
      "2606:4700:4700::1111%eth0",
      "[2606:4700:4700::1111%eth0]",
      "[1.1.1.1]",
      "[127.0.0.1]",
    ];
    for (const ip of blockedIps) {
      assert.equal(isPrivateOrDisallowedIp(ip), true, `Must block ${ip}`);
    }

    assert.equal(isPrivateOrDisallowedIp("1.1.1.1"), false);
    assert.equal(isPrivateOrDisallowedIp("2606:4700:4700::1111"), false);
    assert.equal(isPrivateOrDisallowedIp("[2606:4700:4700::1111]"), false);
    assert.equal(isCanonicalLoopbackIp("[127.0.0.1]"), false);
    assert.equal(isCanonicalLoopbackIp("::1%lo"), false);
    assert.equal(isCanonicalLoopbackIp("[::1]"), true);

    await assert.rejects(
      () => resolveAndPinHost("[1.1.1.1]", { allowLoopbackHttp: false }),
      /SSRF guard/,
    );
    await assert.rejects(
      () => resolveAndPinHost("2606:4700:4700::1111%eth0", { allowLoopbackHttp: false }),
      /SSRF guard/,
    );
    await assert.rejects(
      () =>
        resolveAndPinHost("api.paymos.io", {
          allowLoopbackHttp: false,
          resolveAll: async () => [
            { address: "1.1.1.1", family: 4 },
            { address: "169.254.169.254", family: 4 },
          ],
        }),
      /SSRF guard/,
    );
  });
});

describe("Canonical Paymos Wire Fidelity & Hardened Transport", () => {
  it("enforces domain validation rules (wgt_ ban, fiat+network ban, customer_fee_percent, products, withdrawals, refunds)", () => {
    // Invoices: allow WGT_.abc123 & order-wgt_123; block lowercase wgt_ and wgt_foo%20sk_live_SECRET99
    assert.equal(
      validateCreateInvoiceInput({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "WGT_.abc123",
      }).external_order_id,
      "WGT_.abc123",
    );
    assert.equal(
      validateCreateInvoiceInput({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "order-wgt_123",
      }).external_order_id,
      "order-wgt_123",
    );
    for (const badOrderId of ["wgt_123", "wgt_.abc123", "wgt_foo%20sk_live_SECRET99", "order-wgt_foo%20sk_live_SECRET99"]) {
      assert.throws(() =>
        validateCreateInvoiceInput({
          project_id: "prj_1",
          amount: "10.00",
          currency: "USD",
          external_order_id: badOrderId,
        }),
      );
    }

    // Fiat + network ban
    assert.throws(
      () =>
        validateCreateInvoiceInput({
          project_id: "prj_1",
          amount: "10.00",
          currency: "USD",
          external_order_id: "ord_1",
          network: "TRC20",
        }),
      /fiat/i,
    );

    // customer_fee_percent 0..100 integer only
    assert.equal(
      validateCreateInvoiceInput({
        amount: "10.00",
        currency: "USD",
        external_order_id: "ord_fee",
        customer_fee_percent: 50,
      }).customer_fee_percent,
      50,
    );
    assert.throws(() =>
      validateCreateInvoiceInput({
        amount: "10.00",
        currency: "USD",
        external_order_id: "ord_fee_bad",
        customer_fee_percent: 101,
      }),
    );

    // products 1..50 Unicode scalars, quantity 1..2_147_483_647
    const prodBody = validateCreateInvoiceInput({
      amount: "20.00",
      currency: "USD",
      external_order_id: "ord_prod",
      products: [{ title: "Item \u{1F680}", quantity: 2_147_483_647, unit_amount: "0.00" }],
    });
    assert.equal(prodBody.products.length, 1);
    assert.throws(() =>
      validateCreateInvoiceInput({
        amount: "20.00",
        currency: "USD",
        external_order_id: "ord_prod_bad_qty",
        products: [{ title: "Item", quantity: 2_147_483_648, unit_amount: "1.00" }],
      }),
    );

    // Channels, refunds, withdrawals allow wgt_ prefix (no ban) and strictly validate fields
    assert.equal(
      validateCreatePaymentChannelInput({ project_id: "prj_1", external_id: "wgt_ch_1" }).external_id,
      "wgt_ch_1",
    );
    assert.equal(
      validateCreateRefundInput({ invoice_id: "inv_1", mode: "full", external_order_id: "wgt_ref_1" })
        .external_order_id,
      "wgt_ref_1",
    );
    assert.throws(() =>
      validateCreateRefundInput({
        invoice_id: "inv_1",
        mode: "full",
        external_order_id: "ref_1",
        amount: "10.00",
      }),
    );

    // Withdrawal: strictly 5 fields without project_id + TRON Base58Check
    assert.throws(() =>
      validateCreateWithdrawalInput({
        project_id: "prj_1",
        destination_address: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
        network: "TRC20",
        currency: "USDT",
        amount: "10.00",
        external_order_id: "wd_1",
      }),
    );
    assert.throws(() =>
      validateCreateWithdrawalInput({
        destination_address: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6u",
        network: "TRC20",
        currency: "USDT",
        amount: "10.00",
        external_order_id: "wd_bad_tron",
      }),
    );
  });

  it("exercises live loopback Paymos server across all endpoints, pagination cursor binding, 3xx ban, 1 MiB cap, and Slowloris timeout", async () => {
    const seenRequests = [];

    const server = createServer((req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const bodyText = Buffer.concat(chunks).toString("utf8");
        const url = new URL(req.url, "http://127.0.0.1");
        seenRequests.push({
          method: req.method,
          pathname: url.pathname,
          search: url.search,
          auth: req.headers.authorization,
          ts: req.headers["x-request-timestamp"],
          body: bodyText,
        });

        if (url.pathname === "/v1/time") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ server_time: 1700000123 }));
          return;
        }
        if (url.pathname === "/v1/balances") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify([{ currency: "USDT", available: "250.50", pending: "0.00" }]));
          return;
        }
        if (url.pathname === "/v1/invoices" && req.method === "POST") {
          res.writeHead(201, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              invoice_id: "inv_live_e2e_1",
              status: "awaiting_client",
              is_final: false,
              is_test: true,
              amount: "29.00",
              currency: "USD",
              hosted_checkout_url: "https://checkout.paymos.io/invoice/inv_live_e2e_1",
              payment_url: "https://pay.paymos.io/i/inv_live_e2e_1",
              created_at: 1700000100,
              expires_at: 1700003700,
            }),
          );
          return;
        }
        if (url.pathname === "/v1/invoices/inv_redirect") {
          res.writeHead(302, { Location: "https://evil.example/steal" });
          res.end();
          return;
        }
        if (url.pathname === "/v1/invoices/inv_huge") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(`{"invoice_id":"inv_huge","pad":"${"x".repeat(1_100_000)}"}`);
          return;
        }
        if (url.pathname === "/v1/invoices/inv_slow") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.write('{"invoice_id":');
          // Intentionally stall to trigger Slowloris deadline
          return;
        }
        if (url.pathname === "/v1/payment-channels" && req.method === "GET") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              items: [
                {
                  id: "pch_prov_1",
                  project_id: "prj_1",
                  external_id: "cust_42",
                  status: "provisioning",
                  is_accepting_payments: false,
                  is_fully_provisioned: false,
                  is_test: true,
                  applied_fee_percent: 1.0,
                  customer_fee_percent: 0,
                  networks: [
                    {
                      network: "TRC20",
                      status: "provisioning",
                      tokens: [{ symbol: "USDT" }],
                    },
                  ],
                  created_at: 1700000100,
                  updated_at: 1700000100,
                },
              ],
              next_cursor: null,
            }),
          );
          return;
        }
        if (url.pathname === "/v1/payment-channel-deposits") {
          const isPage2 = url.searchParams.get("cursor") === "cur_page_2";
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              items: [
                {
                  id: isPage2 ? "pcd_2" : "pcd_1",
                  status: "confirmed",
                  is_final: true,
                  is_test: true,
                  currency: "USDT",
                  network: "TRC20",
                  chain_id: 728126428,
                  gross: "50.00",
                  confirmed_at: 1700000200,
                },
              ],
              next_cursor: isPage2 ? "cur_page_3" : "cur_page_2",
              blocked: isPage2 ? { deposit_id: "pcd_3", reason: "awaiting_confirmation" } : null,
            }),
          );
          return;
        }
        if (url.pathname === "/v1/refunds" && req.method === "GET") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ items: [], next_cursor: null }));
          return;
        }

        res.writeHead(404, { "Content-Type": "application/problem+json" });
        res.end(
          JSON.stringify({
            type: "https://paymos.io/docs/errors/codes#not_found",
            title: "Not Found",
            status: 404,
            detail: "Resource not found.",
            code: "not_found",
          }),
        );
      });
    });

    await new Promise((r) => server.listen(0, "127.0.0.1", r));
    const { port } = server.address();
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      const client = createPaymosServerClient({
        apiKey: PK_TEST,
        apiSecret: SK_TEST,
        payoutApiKey: RK_TEST,
        payoutApiSecret: SK_TEST,
        baseUrl,
        allowLoopbackHttp: true,
        timeoutMs: 200,
        maxRetries: 0,
      });

      // 1) GET /v1/time is UNSIGNED
      const time = await client.getTime();
      assert.equal(time.server_time, 1700000123);
      const timeReq = seenRequests.at(-1);
      assert.equal(timeReq.auth, undefined);
      assert.equal(timeReq.ts, undefined);

      // 2) GET /v1/balances uses Payout rk_* key and parses top-level JSON array
      const balances = await client.getBalances();
      assert.equal(balances.length, 1);
      assert.equal(balances.at(0).currency, "USDT");
      assert.equal(balances.at(0).available, "250.50");
      assert.ok(seenRequests.at(-1).auth.startsWith(`HMAC-SHA256 ${RK_TEST}:`));

      // Payment-only client MUST reject getBalances
      const paymentOnly = new PaymosClient({
        apiKey: PK_TEST,
        apiSecret: SK_TEST,
        baseUrl,
        allowLoopbackHttp: true,
      });
      await assert.rejects(() => paymentOnly.getBalances(), /Payout key/);

      // 3) Payment channel provisioning (omits address & minimum_deposit) + repeated status
      const channels = await client.listPaymentChannels({
        status: ["active", "provisioning"],
      });
      assert.equal(channels.items.length, 1);
      assert.equal(channels.items.at(0).status, "provisioning");
      assert.equal(seenRequests.at(-1).search, "?status=active&status=provisioning");

      // 4) Deposit feed: confirmed_from re-sent on page 2+, non-null next_cursor, paired blocked
      const page1 = await client.listPaymentChannelDeposits({ confirmed_from: 1700000000, limit: 10 });
      assert.equal(page1.next_cursor, "cur_page_2");
      const page2 = await client.listPaymentChannelDeposits({ cursor: page1.next_cursor });
      assert.equal(page2.next_cursor, "cur_page_3");
      assert.equal(page2.blocked.deposit_id, "pcd_3");
      assert.ok(
        seenRequests.at(-1).search.includes("confirmed_from=1700000000"),
        "confirmed_from must be re-sent on page 2+",
      );
      await assert.rejects(
        () => client.listPaymentChannelDeposits({ cursor: page1.next_cursor, confirmed_from: 1700000999 }),
        /confirmed_from/,
      );

      // Required boolean is_test & is_final consistency on deposit records
      assert.throws(() =>
        normalizePaymentChannelDepositRecord(
          { id: "pcd_bad", status: "confirmed", is_final: false, is_test: true, currency: "USDT", network: "TRC20", gross: "10.00" },
          true,
        ),
      );
      assert.throws(() =>
        normalizePaymentChannelDepositRecord(
          { id: "pcd_notest", status: "confirmed", is_final: true, currency: "USDT", network: "TRC20", gross: "10.00" },
          true,
        ),
      );

      // 5) Refunds RFC 3339 strict from < to + listInvoices created_from < created_to <= 253_402_300_799
      await client.listRefunds({
        created_from: "2026-01-01T00:00:00Z",
        created_to: "2026-01-02T00:00:00Z",
      });
      await assert.rejects(
        () =>
          client.listRefunds({
            created_from: "2026-01-02T00:00:00Z",
            created_to: "2026-01-01T00:00:00Z",
          }),
        /strictly earlier/,
      );
      await assert.rejects(
        () => client.listInvoices({ created_from: 100, created_to: 100 }),
        /strictly less/,
      );
      await assert.rejects(
        () => client.listInvoices({ created_to: 253_402_300_800 }),
        /253402300799/,
      );

      // 6) 3xx redirect ban, >1 MiB cap, Slowloris wall-clock deadline
      await assert.rejects(
        () => client.getInvoice("inv_redirect"),
        (err) => err instanceof PaymosHttpError && err.code === "upstream_redirect_forbidden",
      );
      await assert.rejects(
        () => client.getInvoice("inv_huge"),
        (err) => err instanceof PaymosHttpError && err.code === "response_too_large",
      );
      await assert.rejects(
        () => client.getInvoice("inv_slow"),
        (err) => err instanceof PaymosHttpError && err.code === "upstream_timeout",
      );
    } finally {
      server.closeAllConnections();
      await new Promise((r) => server.close(r));
    }
  });
});
