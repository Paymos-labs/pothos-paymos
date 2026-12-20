import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  containsSecretOrCredential,
  isCleanAllowingWidgetToken,
  PaymosRedactor,
  redactObject,
  redactSecrets,
} from "../dist/esm/index.js";

// Build synthetic >=20-char test tokens dynamically so no realistic credential literal lives in repo files.
const SYN_SK_LIVE = ["sk", "live", "AbCdEfGh1234567890XyZ"].join("_");
const SYN_PK_LIVE = ["pk", "live", "9876543210AbCdEfGhIj"].join("_");
const SYN_RK_LIVE = ["rk", "live", "PayoutKey1234567890AB"].join("_");
const SYN_WHSEC = ["whsec", "a1b2c3d4e5f60718293a4b5c"].join("_");

describe("PaymosRedactor — strictly O(N), ANSI/VT500, Auth headers, widget smuggling, recursive objects", () => {
  it("redacts API keys, signing secrets, webhook secrets, URL userinfo, and X-Webhook-Signature", () => {
    const input = [
      `pk=${SYN_PK_LIVE}`,
      `rk=${SYN_RK_LIVE}`,
      `sk=${SYN_SK_LIVE}`,
      `wh=${SYN_WHSEC}`,
      "url=https://merchant:SuperSecretPass99@api.paymos.io/v1/invoices",
      "X-Webhook-Signature: t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
    ].join(" | ");

    assert.equal(containsSecretOrCredential(input), true);
    const out = redactSecrets(input);
    assert.ok(!out.includes(SYN_PK_LIVE));
    assert.ok(!out.includes(SYN_RK_LIVE));
    assert.ok(!out.includes(SYN_SK_LIVE));
    assert.ok(!out.includes(SYN_WHSEC));
    assert.ok(!out.includes("SuperSecretPass99"));
    assert.ok(!out.includes("8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"));
    assert.ok(out.includes("[REDACTED]"));
  });

  it("collapses nested SGR/CSI depth 20,000+ in O(N) and fails closed past 65,536", () => {
    const depth = 20_000;
    const nested =
      `${"\x1b[31".repeat(depth)}${SYN_SK_LIVE.slice(0, 8)}${"m".repeat(depth)}${SYN_SK_LIVE.slice(8)}`;

    const t0 = performance.now();
    const out = redactSecrets(nested);
    const elapsedMs = performance.now() - t0;

    assert.ok(!out.includes(SYN_SK_LIVE.slice(8)), "Secret hidden behind 20k nested SGR must be redacted");
    assert.ok(out.includes("[REDACTED]"));
    assert.ok(elapsedMs < 2_500, `Expected O(N) runtime (<2500ms), got ${elapsedMs.toFixed(1)}ms`);

    const overDepth = `${"\x1b[".repeat(70_000)}m`;
    assert.equal(redactSecrets(overDepth), "[REDACTED]");
  });

  it("blocks embedded 2-byte ESC/nF inside CSI, VT500-aborted control strings + inner secrets, aborted CSI/nF, and re-fused 2-byte ESC finals", () => {
    const bypassPayloads = [
      // Embedded 2-byte ESC & nF `\x1b(B` inside CSI
      "sk_te\x1b[3\x1bM1mst_SECRET99",
      "sk_te\x1b[3\x1b71mst_SECRET99",
      "sk_te\x1b[3\x1b(B1mst_SECRET99",
      "sk_te\x1b[3\x1b\x1b[0mM1mst_SECRET99",
      // VT500-aborted control strings + inner DCS/SOS/OSC secrets
      "sk_te\x1bPx\x1b[0mst_SECRET99",
      "sk_te\x1b]0;x\x9b0mst_SECRET99",
      "sk_te\x1b_x\x1bMst_SECRET99",
      "sk_te\x1b^x\x18st_SECRET99",
      "sk_te\x1bXx\x1ast_SECRET99",
      `\x1b]0;${SYN_SK_LIVE}\x1b[0m`,
      `\x1bP${SYN_SK_LIVE}\x1b[0m`,
      `\x1bX${SYN_SK_LIVE}\x1b[0m`,
      // VT500-aborted CSI & nF
      "sk_te\x1b[3\x18st_SECRET99",
      "sk_te\x1b[3\x1ast_SECRET99",
      "sk_te\x1b( \x18st_SECRET99",
      "sk_te\x1b( \x1ast_SECRET99",
      "sk_te\x1b[3\x1b[0mst_SECRET99",
      // Re-fused 2-byte ESC finals with non-SGR inner sequences
      "sk_te\x1b\x1b7Mst_SECRET99",
      "sk_te\x1b\x1b]0;x\x07Mst_SECRET99",
      "sk_te\x1b\x1b]0;x\x1b\\Mst_SECRET99",
      // Genuine ST/BEL after embedded SGR takes precedence
      "sk_te\x1b]0;x\x1b[0my\x07st_SECRET99",
    ];

    for (const payload of bypassPayloads) {
      const out = redactSecrets(payload);
      assert.ok(
        !out.includes("SECRET99") && !out.includes("AbCdEfGh1234567890XyZ"),
        `Redactor leaked secret for ${JSON.stringify(payload)} -> ${JSON.stringify(out)}`,
      );
      assert.ok(out.includes("[REDACTED]"));
    }

    // O(N) check on 10,000 repeated VT500-aborted control strings
    const repeatAborted = "\x1b]0;x\x1b[0m".repeat(10_000) + SYN_SK_LIVE;
    const t0 = performance.now();
    const outLarge = redactSecrets(repeatAborted);
    const elapsedMs = performance.now() - t0;
    assert.ok(!outLarge.includes("AbCdEfGh1234567890XyZ"));
    assert.ok(elapsedMs < 2_500, `Expected O(N) runtime on 10k aborted OSCs, got ${elapsedMs.toFixed(1)}ms`);
  });

  it("tracks multi-scheme Authorization / Proxy-Authorization in O(N) (250+ spaces, obs-fold, JSON-quoted, unclosed inner JSON quote) with Zero-FP on WWW-Authenticate", () => {
    const mustRedact = [
      { raw: `Authorization:${" ".repeat(300)}Bearer TopSecretBearerToken999999`, secret: "TopSecretBearerToken999999" },
      { raw: 'Authorization: Basic "ok"', secret: '"ok"' },
      { raw: 'Basic "ok SECRET2"', secret: "SECRET2" },
      { raw: 'Authorization: Basic "a b"', secret: "a b" },
      { raw: 'Authorization: Basic ok id="SECRET99"', secret: "SECRET99" },
      { raw: 'Basic ok id="SECRET99"', secret: "SECRET99" },
      { raw: 'Basic "ok" id="SECRET99"', secret: "SECRET99" },
      { raw: 'Authorization: HMAC-SHA256 ok, id="SECRET99"', secret: "SECRET99" },
      {
        raw: 'Authorization: Digest username="alice", realm="Paymos", nonce="n1", uri="/v1", response="SECRET99"',
        secret: "SECRET99",
      },
      {
        raw: 'Authorization: OAuth realm="Paymos", oauth_consumer_key="ck", oauth_token="SECRET99", oauth_signature="SIG99"',
        secret: "SECRET99",
      },
      { raw: 'Digest username="alice", response="SECRET99"', secret: "SECRET99" },
      { raw: 'OAuth oauth_token="SECRET99", oauth_signature="SIG99"', secret: "SECRET99" },
      { raw: 'Authorization: CustomScheme x, Basic realm="SECRET99"', secret: "SECRET99" },
      {
        raw: 'Proxy-Authorization: CustomScheme x,\r\n Basic realm="SECRET99"\r\nX-Other: safe',
        secret: "SECRET99",
      },
    ];

    for (const tc of mustRedact) {
      const out = redactSecrets(tc.raw);
      assert.ok(!out.includes(tc.secret), `Must redact ${tc.secret} in ${tc.raw} -> ${out}`);
      assert.ok(out.includes("[REDACTED]"));
    }

    // Unclosed inner JSON quotes MUST redact secret AND preserve the outer JSON closing `"`!
    for (const rawJson of [
      '{"Authorization":"Basic \\"SECRET99","status":"ok"}',
      '{"Authorization":"Basic \\"ok","status":"ok"}',
      '{"msg":"Basic \\"SECRET99","status":"ok"}',
    ]) {
      const scrubbed = redactSecrets(rawJson);
      assert.ok(!scrubbed.includes("SECRET99"), `Leaked secret in ${scrubbed}`);
      const parsed = JSON.parse(scrubbed);
      assert.equal(parsed.status, "ok");
    }

    // Multi-line HTTP headers + JSON WWW-Authenticate Zero-FP
    const multiHeader =
      'Authorization: CustomScheme x, Basic realm="SECRET99"\r\nWWW-Authenticate: Basic realm="Paymos"';
    const scrubbedMulti = redactSecrets(multiHeader);
    assert.ok(!scrubbedMulti.includes("SECRET99"));
    assert.ok(scrubbedMulti.includes('WWW-Authenticate: Basic realm="Paymos"'));

    const wwwDigest =
      'WWW-Authenticate: Digest realm="Paymos", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", qop="auth", algorithm="SHA-256"';
    assert.equal(redactSecrets(wwwDigest), wwwDigest);

    const prose = "SHA-256 digest verification failed during OAuth configuration check.";
    assert.equal(redactSecrets(prose), prose);
  });

  it("maintains strictly linear O(N) runtime (< 20ms at N=8000) on adversarial auth payloads", () => {
    const adversarial = [
      `Authorization: Basic ${"a=1, ".repeat(1_600)}`,
      `Authorization: ${"Basic ".repeat(1_330)}`,
      `Basic ${'"a", '.repeat(1_600)}`,
      `Authorization:${" ".repeat(8_000)}Bearer TokenSecret123456`,
    ];
    // Warm up JIT once before measuring
    redactSecrets("Authorization: Basic warmup123456");
    for (const payload of adversarial) {
      const t0 = performance.now();
      const out = redactSecrets(payload);
      const elapsedMs = performance.now() - t0;
      assert.ok(elapsedMs < 20, `Expected <20ms for N~8000 auth payload, got ${elapsedMs.toFixed(2)}ms`);
      assert.ok(!out.includes("TokenSecret123456"));
    }
  });

  it("hardens isCleanAllowingWidgetToken against %20 and \\u0073 smuggling while allowing benign widget tokens", () => {
    assert.equal(isCleanAllowingWidgetToken("WGT_.abc123"), true);
    assert.equal(isCleanAllowingWidgetToken("order-wgt_123"), true);
    assert.equal(isCleanAllowingWidgetToken("wgt_order_999"), true);

    assert.equal(isCleanAllowingWidgetToken("wgt_foo%20sk_live_SECRET99"), false);
    assert.equal(isCleanAllowingWidgetToken("wgt_\\u0073k_live_SECRET99"), false);
    assert.equal(isCleanAllowingWidgetToken("wgt_foo\\u0020sk_live_SECRET99"), false);
    assert.equal(isCleanAllowingWidgetToken("order-wgt_foo%20sk_live_SECRET99"), false);
    assert.equal(isCleanAllowingWidgetToken(`wgt_123 ${SYN_SK_LIVE}`), false);
  });

  it("scrubs Map, Set, Error, URL, URLSearchParams, Headers, object keys, cycles, depth>16, and diamond DAGs in O(V+E)", () => {
    const map = new Map();
    map.set(SYN_SK_LIVE, { token: SYN_WHSEC });
    const set = new Set([`Bearer ${SYN_PK_LIVE}`, "safe-value"]);
    const err = new Error(`Failed with ${SYN_SK_LIVE}`);
    const url = new URL(`https://user:${SYN_RK_LIVE}@api.paymos.io/v1/invoices?api_key=${SYN_PK_LIVE}&ok=1`);
    const headers = new Headers({
      Authorization: `HMAC-SHA256 ${SYN_PK_LIVE}:SigSecretValue123456==`,
      "X-Safe": "hello",
    });
    const params = new URLSearchParams({ secret: SYN_WHSEC, limit: "10" });

    const cyclic = {
      map,
      set,
      err,
      url,
      headers,
      params,
      [SYN_WHSEC]: "secret-key-name",
    };
    cyclic.self = cyclic;

    const clean = PaymosRedactor.redactObject(cyclic);
    assert.equal(clean.self, "[Circular]");
    assert.ok(clean.map instanceof Map);
    assert.ok(clean.set instanceof Set);
    assert.ok(clean.params instanceof URLSearchParams);
    const dump = [
      JSON.stringify([...clean.map.entries()]),
      JSON.stringify([...clean.set.values()]),
      clean.params.toString(),
      JSON.stringify(clean),
    ].join(" | ");
    for (const leaked of [SYN_SK_LIVE, SYN_PK_LIVE, SYN_RK_LIVE, SYN_WHSEC, "SigSecretValue123456=="]) {
      assert.ok(!dump.includes(leaked), `redactObject leaked ${leaked}`);
    }

    // Depth > 16 fails closed to "[REDACTED]"
    let deep = { leaf: "ok" };
    for (let i = 0; i < 20; i += 1) {
      deep = { child: deep };
    }
    const scrubbedDeep = redactObject(deep);
    let walk = scrubbedDeep;
    for (let i = 0; i < 17; i += 1) {
      walk = walk.child;
    }
    assert.equal(walk, "[REDACTED]");

    // 14-level diamond DAG completes in O(V+E) linear time (< 50ms)
    const leaf = { secret: SYN_SK_LIVE, safe: "ok" };
    let dag = leaf;
    for (let i = 0; i < 14; i += 1) {
      dag = { left: dag, right: dag };
    }
    const t0 = performance.now();
    const cleanDag = redactObject(dag);
    const elapsedMs = performance.now() - t0;
    assert.ok(elapsedMs < 50, `Expected linear O(V+E) diamond DAG scrub, got ${elapsedMs.toFixed(2)}ms`);
    let cursor = cleanDag;
    for (let i = 0; i < 14; i += 1) {
      assert.strictEqual(cursor.left, cursor.right);
      cursor = cursor.left;
    }
    assert.equal(cursor.secret, "[REDACTED]");
    assert.equal(cursor.safe, "ok");
  });
});
