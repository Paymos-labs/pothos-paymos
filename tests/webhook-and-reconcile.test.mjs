import assert from "node:assert/strict";
import { createServer } from "node:http";
import { connect } from "node:net";
import { describe, it } from "node:test";

import {
  buildPaymosWebhookSignatureHeader,
  createPaymosWebhookHandler,
  InMemoryWebhookReplayStore,
  reconcilePaymosInvoiceEvent,
  reconcilePaymosInvoiceState,
} from "../dist/esm/index.js";

const SECRET_PRIMARY = ["whsec", "pothos_primary_secret_01"].join("_");
const SECRET_PREVIOUS = ["whsec", "pothos_previous_secret_02"].join("_");
const SYN_SK = ["sk", "live", "WebhookLeakProbeSecret98765"].join("_");
const NOW = 1700000000;

function makeSigned(payloadObj, secret = SECRET_PRIMARY, ts = NOW) {
  const rawBody = JSON.stringify(payloadObj);
  const header = buildPaymosWebhookSignatureHeader({ secret, timestamp: ts, rawBody });
  return { rawBody, header };
}

async function rawTcpProbe(port, rawRequestText) {
  return new Promise((resolve, reject) => {
    const sock = connect(port, "127.0.0.1");
    let received = "";
    let closed = false;
    sock.setTimeout(3_000);
    sock.on("connect", () => {
      sock.write(rawRequestText);
    });
    sock.on("data", (chunk) => {
      received += chunk.toString("utf8");
    });
    const finish = () => {
      if (!closed) {
        closed = true;
        resolve(received);
      }
    };
    sock.on("end", finish);
    sock.on("close", finish);
    sock.on("timeout", () => {
      sock.destroy();
      reject(new Error(`TCP probe timed out. Received: ${received}`));
    });
    sock.on("error", (err) => {
      if (received.startsWith("HTTP/1.1 ")) finish();
      else reject(err);
    });
  });
}

describe("Monotonic 9-state invoice reconciler", () => {
  it("enforces awaiting_client-only cancellation, reorg rewinds, stale/untimestamped rejection, immutable expires_at & terminal financial fields, and atomic currency domain", () => {
    const created = reconcilePaymosInvoiceEvent(undefined, {
      event_id: "evt_1",
      event_type: "invoice.awaiting_payment",
      version: 1,
      occurred_at: NOW,
      data: {
        invoice_id: "inv_rec_1",
        status: "awaiting_payment",
        is_final: false,
        is_test: true,
        amount: "100.00",
        currency: "USD",
        expires_at: NOW + 1800,
      },
    });
    assert.equal(created.applied, true);
    assert.equal(created.invoice.status, "awaiting_payment");

    // Cancellation from awaiting_payment MUST be rejected monotonically
    const badCancel = reconcilePaymosInvoiceEvent(created.invoice, {
      event_id: "evt_bad_cancel",
      event_type: "invoice.cancelled",
      version: 1,
      occurred_at: NOW + 10,
      data: { invoice_id: "inv_rec_1", status: "cancelled", is_final: true, is_test: true },
    });
    assert.equal(badCancel.applied, false);
    assert.equal(badCancel.reason, "monotonic_status_preserved");

    // Advance to confirming then perform non-stale reorg rewind -> awaiting_payment
    const confirming = reconcilePaymosInvoiceEvent(created.invoice, {
      event_id: "evt_2",
      event_type: "invoice.confirming",
      version: 1,
      occurred_at: NOW + 20,
      data: { invoice_id: "inv_rec_1", status: "confirming", is_final: false, is_test: true },
    });
    assert.equal(confirming.invoice.status, "confirming");

    // Stale & untimestamped reorg rewinds MUST be ignored
    const staleReorg = reconcilePaymosInvoiceEvent(confirming.invoice, {
      event_id: "evt_stale_reorg",
      event_type: "invoice.awaiting_payment",
      version: 1,
      occurred_at: NOW + 10,
      data: { invoice_id: "inv_rec_1", status: "awaiting_payment", is_final: false, is_test: true },
    });
    assert.equal(staleReorg.applied, false);
    assert.equal(staleReorg.reason, "stale_event_ignored");

    const untimestampedReorg = reconcilePaymosInvoiceState(confirming.invoice, {
      invoice_id: "inv_rec_1",
      status: "awaiting_payment",
      is_final: false,
      is_test: true,
    });
    assert.equal(untimestampedReorg.applied, false);
    assert.equal(untimestampedReorg.reason, "stale_event_ignored");

    // Non-stale reorg rewind succeeds
    const validReorg = reconcilePaymosInvoiceEvent(confirming.invoice, {
      event_id: "evt_reorg_ok",
      event_type: "invoice.awaiting_payment",
      version: 1,
      occurred_at: NOW + 30,
      data: { invoice_id: "inv_rec_1", status: "awaiting_payment", is_final: false, is_test: true },
    });
    assert.equal(validReorg.applied, true);
    assert.equal(validReorg.reorgRewound, true);
    assert.equal(validReorg.invoice.status, "awaiting_payment");

    // Cross-domain currency overwrite MUST throw
    assert.throws(
      () =>
        reconcilePaymosInvoiceState(validReorg.invoice, {
          invoice_id: "inv_rec_1",
          status: "paid",
          is_final: true,
          is_test: true,
          amount: "100.00",
          currency: "USDT",
          order: { amount: "100.00", currency: "USDT" },
          last_occurred_at: NOW + 40,
        }),
      /Cannot replace invoice currency/i,
    );

    // Terminal paid snapshot -> terminal financial fields (amount, order, payment, completed_at, expires_at) are immutable
    const paid = reconcilePaymosInvoiceEvent(validReorg.invoice, {
      event_id: "evt_paid",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: NOW + 50,
      data: {
        invoice_id: "inv_rec_1",
        status: "paid",
        is_final: true,
        is_test: true,
        amount: "100.00",
        currency: "USD",
        completed_at: NOW + 50,
        payment: { network: "TRC20", currency: "USDT", paid: "100.00", expected: "100.00" },
      },
    });
    assert.equal(paid.invoice.status, "paid");

    const tamperedReplay = reconcilePaymosInvoiceState(paid.invoice, {
      invoice_id: "inv_rec_1",
      status: "paid",
      is_final: true,
      is_test: true,
      amount: "0.01",
      currency: "USD",
      completed_at: NOW + 999,
      expires_at: NOW + 10,
      payment: { network: "TRC20", currency: "USDT", paid: "0.01", expected: "0.01" },
      last_occurred_at: NOW + 100,
      last_event_id: "evt_tamper_terminal",
    });
    assert.equal(tamperedReplay.invoice.amount, "100.00");
    assert.equal(tamperedReplay.invoice.payment.paid, "100.00");
    assert.equal(tamperedReplay.invoice.completed_at, NOW + 50);
    assert.equal(tamperedReplay.invoice.expires_at, NOW + 1800);
  });

  it("enforces strict invoice.paid_late validation (is_final===true, paid_late_at>=stored expires_at, stale rejection)", () => {
    const expired = {
      invoice_id: "inv_late_1",
      status: "expired",
      is_final: true,
      is_test: false,
      expires_at: NOW + 500,
      last_occurred_at: NOW + 500,
    };

    // Shifting expires_at earlier in incoming payload cannot bypass paid_late_at >= stored expires_at
    assert.throws(
      () =>
        reconcilePaymosInvoiceEvent(expired, {
          event_id: "evt_late_shift",
          event_type: "invoice.paid_late",
          version: 1,
          occurred_at: NOW + 600,
          data: {
            invoice_id: "inv_late_1",
            status: "expired",
            is_final: true,
            is_test: false,
            expires_at: NOW + 100,
            paid_late_at: NOW + 400,
          },
        }),
      /paid_late_at.*expires_at/i,
    );

    // Omitting is_final MUST throw
    assert.throws(
      () =>
        reconcilePaymosInvoiceEvent(expired, {
          event_id: "evt_late_nofinal",
          event_type: "invoice.paid_late",
          version: 1,
          occurred_at: NOW + 600,
          data: {
            invoice_id: "inv_late_1",
            status: "expired",
            is_test: false,
            paid_late_at: NOW + 600,
          },
        }),
      /is_final/i,
    );

    // Valid paid_late records write-once paid_late_at
    const ok = reconcilePaymosInvoiceEvent(expired, {
      event_id: "evt_late_ok",
      event_type: "invoice.paid_late",
      version: 1,
      occurred_at: NOW + 600,
      data: {
        invoice_id: "inv_late_1",
        status: "expired",
        is_final: true,
        is_test: false,
        paid_late_at: NOW + 600,
      },
    });
    assert.equal(ok.applied, true);
    assert.equal(ok.reason, "paid_late_recorded");
    assert.equal(ok.invoice.paid_late_at, NOW + 600);
    assert.equal(ok.invoice.status, "expired");
  });
});

describe("Hardened Webhook Handler — Pre-body 405->413->415->400, Slowloris 408, Dual Secret, 403 before replay, Stale gate, 503", () => {
  it("enforces live raw TCP pre-body 405 -> 413 -> 415 -> 400 (%ZZ / C0 / DEL) and Slowloris 408 with Connection: close", async () => {
    const handler = createPaymosWebhookHandler({
      environment: "sandbox",
      webhookSecret: SECRET_PRIMARY,
      bodyTimeoutMs: 120,
      nowSeconds: () => NOW,
    });
    const server = createServer((req, res) => {
      void handler.handleNodeRequest(req, res);
    });
    await new Promise((r) => server.listen(0, "127.0.0.1", r));
    const { port } = server.address();

    try {
      const r405 = await rawTcpProbe(
        port,
        [
          "GET /webhooks/%ZZ HTTP/1.1",
          "Host: 127.0.0.1",
          "Content-Type: text/plain",
          "Content-Length: 99999999",
          "",
          "",
        ].join("\r\n"),
      );
      assert.ok(r405.startsWith("HTTP/1.1 405"), r405);
      assert.match(r405, /connection:\s*close/i);

      const r413 = await rawTcpProbe(
        port,
        [
          "POST /webhooks/%ZZ HTTP/1.1",
          "Host: 127.0.0.1",
          "Content-Type: text/plain",
          "Content-Length: 2000000",
          "",
          "",
        ].join("\r\n"),
      );
      assert.ok(r413.startsWith("HTTP/1.1 413"), r413);
      assert.match(r413, /connection:\s*close/i);

      const r415 = await rawTcpProbe(
        port,
        [
          "POST /webhooks/%ZZ HTTP/1.1",
          "Host: 127.0.0.1",
          "Content-Type: text/plain",
          "Content-Length: 500",
          "",
          "",
        ].join("\r\n"),
      );
      assert.ok(r415.startsWith("HTTP/1.1 415"), r415);
      assert.match(r415, /connection:\s*close/i);

      for (const badPath of ["/webhooks/%ZZ", "/webhooks/a%00b", "/webhooks/a%1fb", "/webhooks/a%7fb"]) {
        const r400 = await rawTcpProbe(
          port,
          [
            `POST ${badPath} HTTP/1.1`,
            "Host: 127.0.0.1",
            "Content-Type: application/json",
            "Content-Length: 500",
            "",
            "",
          ].join("\r\n"),
        );
        assert.ok(r400.startsWith("HTTP/1.1 400"), `${badPath} -> ${r400}`);
        assert.match(r400, /connection:\s*close/i);
      }

      const r408 = await rawTcpProbe(
        port,
        [
          "POST /webhooks/paymos HTTP/1.1",
          "Host: 127.0.0.1",
          "Content-Type: application/json",
          "Content-Length: 500",
          `X-Webhook-Signature: t=${NOW},v1=${"0".repeat(64)}`,
          "",
          '{"ev',
        ].join("\r\n"),
      );
      assert.ok(r408.startsWith("HTTP/1.1 408"), r408);
      assert.match(r408, /connection:\s*close/i);
    } finally {
      await new Promise((r) => server.close(r));
    }
  });

  it("enforces dual-secret rotation, 403 is_test BEFORE replay store, stale hook gating, scrubbed 503 on throwing hook, withdrawal/deposit 1-to-1 status, and nowSec forwarding", async () => {
    const beginKeys = [];
    const completedNowSecs = [];
    const baseStore = new InMemoryWebhookReplayStore();
    const spyStore = {
      begin: (k, nowSec) => {
        beginKeys.push(k);
        return baseStore.begin(k, nowSec);
      },
      complete: (k, token, nowSec) => {
        completedNowSecs.push(nowSec);
        return baseStore.complete(k, token, nowSec);
      },
      release: (k, token) => baseStore.release(k, token),
    };

    const existing = {
      invoice_id: "inv_gate_1",
      status: "confirming",
      is_final: false,
      is_test: true,
      last_occurred_at: NOW + 100,
    };

    let hookCalls = 0;
    let shouldThrow = false;
    const handler = createPaymosWebhookHandler({
      environment: "sandbox",
      webhookSecret: SECRET_PRIMARY,
      previousWebhookSecret: SECRET_PREVIOUS,
      replayStore: spyStore,
      nowSeconds: () => NOW,
      getInvoiceState: async () => existing,
      saveInvoiceState: async () => {
        hookCalls += 1;
      },
      onInvoiceSettled: async () => {
        hookCalls += 1;
        if (shouldThrow) throw new Error(`DB down ${SYN_SK}`);
      },
      onWithdrawalEvent: async () => {
        hookCalls += 1;
      },
    });

    // 1) 403 partition mismatch (live event on sandbox handler) MUST reject BEFORE touching replay store
    const wrongEnv = makeSigned({
      event_id: "evt_wrong_env",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: NOW,
      data: { invoice_id: "inv_live_1", status: "paid", is_final: true, is_test: false },
    });
    const r403 = await handler.handleWebRequest(
      new Request("https://api.example/webhooks/paymos", {
        method: "POST",
        headers: { "content-type": "application/json", "x-webhook-signature": wrongEnv.header },
        body: wrongEnv.rawBody,
      }),
    );
    assert.equal(r403.status, 403);
    assert.equal(beginKeys.length, 0, "403 must happen BEFORE replayStore.begin");

    // 2) Dual-secret (previousWebhookSecret) works + stale event NEVER invokes hooks + forwards nowSec to complete
    const staleSigned = makeSigned(
      {
        event_id: "evt_stale_prev_secret",
        event_type: "invoice.awaiting_payment",
        version: 1,
        occurred_at: NOW,
        data: { invoice_id: "inv_gate_1", status: "awaiting_payment", is_final: false, is_test: true },
      },
      SECRET_PREVIOUS,
    );
    const rStale = await handler.handleWebRequest(
      new Request("https://api.example/webhooks/paymos", {
        method: "POST",
        headers: { "content-type": "application/json", "x-webhook-signature": staleSigned.header },
        body: staleSigned.rawBody,
      }),
    );
    assert.equal(rStale.status, 200);
    assert.equal(hookCalls, 0);
    assert.equal(completedNowSecs.at(0), NOW);

    // 3) withdrawal.completion_rewound -> signed (rejects pending_review)
    const badRewind = makeSigned({
      event_id: "evt_bad_wd_rewind",
      event_type: "withdrawal.completion_rewound",
      version: 1,
      occurred_at: NOW,
      data: { withdrawal_id: "wdr_1", status: "pending_review", is_final: false, is_test: true },
    });
    const rBadRewind = await handler.handleWebRequest(
      new Request("https://api.example/webhooks/paymos", {
        method: "POST",
        headers: { "content-type": "application/json", "x-webhook-signature": badRewind.header },
        body: badRewind.rawBody,
      }),
    );
    assert.equal(rBadRewind.status, 400);

    const okRewind = makeSigned({
      event_id: "evt_ok_wd_rewind",
      event_type: "withdrawal.completion_rewound",
      version: 1,
      occurred_at: NOW,
      data: { withdrawal_id: "wdr_1", status: "signed", is_final: false, is_test: true },
    });
    const rOkRewind = await handler.handleWebRequest(
      new Request("https://api.example/webhooks/paymos", {
        method: "POST",
        headers: { "content-type": "application/json", "x-webhook-signature": okRewind.header },
        body: okRewind.rawBody,
      }),
    );
    assert.equal(rOkRewind.status, 200);

    // 4) Throwing fulfillment hook returns scrubbed 503 (zero secret leak!)
    shouldThrow = true;
    const paidEv = makeSigned({
      event_id: "evt_throw_503",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: NOW + 200,
      data: { invoice_id: "inv_gate_1", status: "paid", is_final: true, is_test: true },
    });
    const r503 = await handler.handleWebRequest(
      new Request("https://api.example/webhooks/paymos", {
        method: "POST",
        headers: { "content-type": "application/json", "x-webhook-signature": paidEv.header },
        body: paidEv.rawBody,
      }),
    );
    assert.equal(r503.status, 503);
    const body503 = await r503.text();
    assert.ok(!body503.includes(SYN_SK), "503 response must never leak secret from throwing hook");
  });
});
