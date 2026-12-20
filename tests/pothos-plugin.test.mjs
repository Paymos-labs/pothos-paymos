import assert from "node:assert/strict";
import { createServer } from "node:http";
import { describe, it } from "node:test";

import {
  createPaymosErrorFormatter,
  createPaymosServerClient,
  formatPaymosProblem,
  PAYMOS_POTHOS_PLUGIN_NAME,
  PaymosGraphQLError,
  PaymosHttpError,
  PaymosPothosPlugin,
  registerPaymosPlugin,
  registerPaymosSchema,
  scrubGraphQLResult,
} from "../dist/esm/index.js";

const PK_TEST = ["pk", "test", "pothos_test_key_01"].join("_");
const RK_TEST = ["rk", "test", "pothos_payout_key_01"].join("_");
const SK_TEST = ["sk", "test", "pothos_test_secret_01"].join("_");
const SYN_SK = ["sk", "live", "GraphQLSecretLeakProbe9988"].join("_");
const SYN_WHSEC = ["whsec", "graphql_probe_secret_9988"].join("_");

/** Minimal zero-dependency structural Pothos v4 SchemaBuilder harness for unit/E2E verification. */
function createMockPothosBuilder(options = {}) {
  const enums = new Map();
  const objects = new Map();
  const inputs = new Map();
  const queries = new Map();
  const mutations = new Map();
  const registeredConfigs = new Set();

  const makeArgBuilder = () => {
    const fn = (opts) => ({ kind: "Arg", ...opts });
    fn.string = (opts = {}) => ({ kind: "Arg", type: "String", ...opts });
    fn.int = (opts = {}) => ({ kind: "Arg", type: "Int", ...opts });
    fn.float = (opts = {}) => ({ kind: "Arg", type: "Float", ...opts });
    fn.boolean = (opts = {}) => ({ kind: "Arg", type: "Boolean", ...opts });
    return fn;
  };

  const makeFieldBuilder = () => ({
    arg: makeArgBuilder(),
    string: (opts = {}) => ({ type: "String", ...opts }),
    int: (opts = {}) => ({ type: "Int", ...opts }),
    float: (opts = {}) => ({ type: "Float", ...opts }),
    boolean: (opts = {}) => ({ type: "Boolean", ...opts }),
    field: (opts) => ({ ...opts }),
  });

  const makeInputBuilder = () => ({
    string: (opts = {}) => ({ type: "String", ...opts }),
    int: (opts = {}) => ({ type: "Int", ...opts }),
    float: (opts = {}) => ({ type: "Float", ...opts }),
    boolean: (opts = {}) => ({ type: "Boolean", ...opts }),
    field: (opts) => ({ ...opts }),
  });

  return {
    options,
    enums,
    objects,
    inputs,
    queries,
    mutations,
    configStore: {
      hasConfig: (name) => registeredConfigs.has(name),
    },
    enumType(name, opts) {
      registeredConfigs.add(name);
      const ref = { kind: "Enum", name, ...opts };
      enums.set(name, ref);
      return ref;
    },
    objectRef(name) {
      const ref = {
        kind: "Object",
        name,
        implement(opts) {
          registeredConfigs.add(name);
          const fields = opts.fields(makeFieldBuilder());
          const full = { kind: "Object", name, description: opts.description, fields };
          objects.set(name, full);
          return full;
        },
      };
      return ref;
    },
    inputType(name, opts) {
      registeredConfigs.add(name);
      const fields = opts.fields(makeInputBuilder());
      const ref = { kind: "InputObject", name, description: opts.description, fields };
      inputs.set(name, ref);
      return ref;
    },
    queryType() {
      registeredConfigs.add("Query");
      return { kind: "Query" };
    },
    queryFields(cb) {
      const fields = cb(makeFieldBuilder());
      for (const [k, v] of Object.entries(fields)) {
        queries.set(k, v);
      }
    },
    mutationType() {
      registeredConfigs.add("Mutation");
      return { kind: "Mutation" };
    },
    mutationFields(cb) {
      const fields = cb(makeFieldBuilder());
      for (const [k, v] of Object.entries(fields)) {
        mutations.set(k, v);
      }
    },
  };
}

describe("Pothos GraphQL v4 Schema Registration, Resolvers, Plugin & Error/Result Scrubbing", () => {
  it("registers all canonical enums, objects, inputs, 11 queries, and 7 mutations with XAUT gold-backed separation & fail-closed hostedCheckoutUrl", () => {
    const builder = createMockPothosBuilder();
    const reg = registerPaymosSchema(builder);

    // Duplicate registration fails closed
    assert.throws(() => registerPaymosSchema(builder), /already been registered/i);

    // Enums
    assert.deepEqual(
      Object.values(builder.enums.get("PaymosInvoiceStatus").values).map((v) => v.value),
      [
        "awaiting_client",
        "awaiting_payment",
        "confirming",
        "underpaid_waiting",
        "paid",
        "paid_over",
        "underpaid",
        "expired",
        "cancelled",
      ],
    );

    const assetEnum = builder.enums.get("PaymosAssetCode");
    assert.deepEqual(Object.keys(assetEnum.values), ["USDT", "USDC", "USD1", "DAI", "XAUT"]);
    assert.match(assetEnum.values.XAUT.description, /gold-backed/i);
    assert.match(assetEnum.values.XAUT.description, /ERC20-only/i);
    assert.ok(!/stablecoin/i.test(assetEnum.values.XAUT.description));

    assert.equal(Object.keys(builder.enums.get("PaymosDepositNetwork").values).length, 13);
    assert.equal(Object.keys(builder.enums.get("PaymosWithdrawalNetwork").values).length, 11);
    assert.deepEqual(
      Object.values(builder.enums.get("PaymosPaymentChannelStatus").values).map((v) => v.value),
      ["active", "blocked", "provisioning"],
    );
    assert.deepEqual(
      Object.values(builder.enums.get("PaymosRefundMode").values).map((v) => v.value),
      ["full", "overpayment"],
    );

    // 11 Queries & 7 Mutations
    assert.deepEqual([...reg.queries], [
      "paymosServerTime",
      "paymosBalances",
      "paymosInvoice",
      "paymosInvoices",
      "paymosPaymentChannel",
      "paymosPaymentChannels",
      "paymosPaymentChannelDeposits",
      "paymosWithdrawal",
      "paymosWithdrawals",
      "paymosRefund",
      "paymosRefunds",
    ]);
    assert.deepEqual([...reg.mutations], [
      "createPaymosInvoice",
      "confirmPaymosInvoicePayment",
      "cancelPaymosInvoice",
      "createPaymosPaymentChannel",
      "createPaymosWithdrawal",
      "cancelPaymosWithdrawal",
      "createPaymosRefund",
    ]);

    // Monetary fields are String-only
    const invoiceFields = builder.objects.get("PaymosInvoice").fields;
    assert.equal(invoiceFields.amount.type, "String");
    const balanceFields = builder.objects.get("PaymosBalance").fields;
    assert.equal(balanceFields.available.type, "String");
    assert.equal(balanceFields.pending.type, "String");
    assert.equal(balanceFields.locked.type, "String");
    assert.equal(balanceFields.total.type, "String");

    // hostedCheckoutUrl fail-closed validation bound to invoice_id
    const goodUrl = invoiceFields.hostedCheckoutUrl.resolve({
      invoice_id: "inv_ok_1",
      hosted_checkout_url: "https://checkout.paymos.io/invoice/inv_ok_1",
    });
    assert.equal(goodUrl, "https://checkout.paymos.io/invoice/inv_ok_1");

    assert.throws(
      () =>
        invoiceFields.hostedCheckoutUrl.resolve({
          invoice_id: "inv_ok_1",
          hosted_checkout_url: "https://evil.example/invoice/inv_ok_1",
        }),
      (err) => err instanceof PaymosGraphQLError && err.extensions.code === "invalid_checkout_url",
    );
    assert.throws(
      () =>
        invoiceFields.hostedCheckoutUrl.resolve({
          invoice_id: "inv_ok_1",
          hosted_checkout_url: "https://checkout.paymos.io/invoice/inv_other",
        }),
      (err) => err instanceof PaymosGraphQLError && err.extensions.code === "invalid_checkout_url",
    );

    // PaymosProblem scrubs accidental credentials in field resolvers
    const problemFields = builder.objects.get("PaymosProblem").fields;
    const scrubbedDetail = problemFields.detail.resolve({
      type: "https://paymos.io/docs/errors/codes#bad",
      title: "Bad Request",
      status: 400,
      detail: `Failed with ${SYN_SK}`,
      code: "bad",
    });
    assert.ok(!scrubbedDetail.includes(SYN_SK));
    assert.ok(scrubbedDetail.includes("[REDACTED]"));
  });

  it("executes registered queries & mutations against a loopback Paymos HTTP server and enforces rk_* payout scope", async () => {
    const server = createServer((req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const url = new URL(req.url, "http://127.0.0.1");
        if (url.pathname === "/v1/time") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ server_time: 1700001234 }));
          return;
        }
        if (url.pathname === "/v1/balances") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify([{ currency: "USDT", available: "99.99" }]));
          return;
        }
        if (url.pathname === "/v1/invoices" && req.method === "POST") {
          res.writeHead(201, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              invoice_id: "inv_gql_1",
              status: "awaiting_client",
              is_final: false,
              is_test: true,
              amount: "49.00",
              currency: "USD",
              hosted_checkout_url: "https://checkout.paymos.io/invoice/inv_gql_1",
            }),
          );
          return;
        }
        if (url.pathname === "/v1/invoices/inv_gql_1" && req.method === "GET") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              invoice_id: "inv_gql_1",
              status: "awaiting_payment",
              is_final: false,
              is_test: true,
              amount: "49.00",
              currency: "USD",
              hosted_checkout_url: "https://checkout.paymos.io/invoice/inv_gql_1",
            }),
          );
          return;
        }
        if (url.pathname === "/v1/payment-channel-deposits") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              items: [
                {
                  id: "pcd_gql_1",
                  status: "confirmed",
                  is_final: true,
                  is_test: true,
                  currency: "USDC",
                  network: "BASE",
                  chain_id: 8453,
                  gross: "15.00",
                },
              ],
              next_cursor: "cur_gql_next",
            }),
          );
          return;
        }
        res.writeHead(404, { "Content-Type": "application/problem+json" });
        res.end(
          JSON.stringify({
            type: "https://paymos.io/docs/errors/codes#not_found",
            title: "Not Found",
            status: 404,
            detail: "Invoice not found.",
            code: "not_found",
          }),
        );
      });
    });

    await new Promise((r) => server.listen(0, "127.0.0.1", r));
    const { port } = server.address();
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      const fullClient = createPaymosServerClient({
        apiKey: PK_TEST,
        apiSecret: SK_TEST,
        payoutApiKey: RK_TEST,
        payoutApiSecret: SK_TEST,
        baseUrl,
        allowLoopbackHttp: true,
      });
      const paymentOnlyClient = createPaymosServerClient({
        apiKey: PK_TEST,
        apiSecret: SK_TEST,
        baseUrl,
        allowLoopbackHttp: true,
      });

      const builder = createMockPothosBuilder();
      registerPaymosSchema(builder);

      const timeRes = await builder.queries.get("paymosServerTime").resolve({}, {}, { paymos: fullClient });
      assert.equal(timeRes.server_time, 1700001234);

      const createdInv = await builder.mutations.get("createPaymosInvoice").resolve(
        {},
        { input: { projectId: "prj_gql_1", amount: "49.00", currency: "USD", externalOrderId: "ord_gql_1" } },
        { paymos: fullClient },
      );
      assert.equal(createdInv.invoice_id, "inv_gql_1");

      const fetchedInv = await builder.queries.get("paymosInvoice").resolve(
        {},
        { invoiceId: "inv_gql_1" },
        { paymos: fullClient },
      );
      assert.equal(fetchedInv.status, "awaiting_payment");

      const balances = await builder.queries.get("paymosBalances").resolve({}, {}, { paymos: fullClient });
      assert.equal(balances.at(0).available, "99.99");

      // Payment-only key MUST be rejected cleanly with payout_key_required (403)
      await assert.rejects(
        () => builder.queries.get("paymosBalances").resolve({}, {}, { paymos: paymentOnlyClient }),
        (err) => err instanceof PaymosGraphQLError && err.extensions.code === "payout_key_required" && err.extensions.status === 403,
      );

      // Missing context client fails cleanly with static message
      await assert.rejects(
        () => builder.queries.get("paymosServerTime").resolve({}, {}, {}),
        (err) => err instanceof PaymosGraphQLError && err.extensions.code === "paymos_client_not_configured",
      );

      const deposits = await builder.queries.get("paymosPaymentChannelDeposits").resolve(
        {},
        { filter: { confirmedFrom: 1700000000, limit: 10 } },
        { paymos: fullClient },
      );
      assert.equal(deposits.next_cursor, "cur_gql_next");
      assert.equal(deposits.items.at(0).gross, "15.00");
    } finally {
      server.closeAllConnections();
      await new Promise((r) => server.close(r));
    }
  });

  it("formats GraphQL errors cleanly via createPaymosErrorFormatter and scrubs GraphQL results in O(V+E)", async () => {
    const formatter = createPaymosErrorFormatter();

    // 1) Unexpected Error with embedded secret -> static safe message + RFC 9457 paymosProblem, zero secret/stack leak
    const formattedUnexpected = formatter(
      {
        message: `Database failure with ${SYN_SK}`,
        path: ["createPaymosInvoice"],
        extensions: {
          stacktrace: [`Error: ${SYN_SK} at secret.ts:1`],
          customKey: SYN_WHSEC,
        },
      },
      { originalError: new Error(`Raw SQL error ${SYN_SK}`) },
    );
    assert.equal(formattedUnexpected.message, "Internal server error.");
    assert.equal(formattedUnexpected.extensions.paymosProblem.detail, "An unexpected error occurred while processing the GraphQL request.");
    assert.equal(formattedUnexpected.extensions.stacktrace, undefined);
    const serializedUnexpected = JSON.stringify(formattedUnexpected);
    assert.ok(!serializedUnexpected.includes(SYN_SK));
    assert.ok(!serializedUnexpected.includes(SYN_WHSEC));

    // 2) PaymosHttpError -> RFC 9457 paymosProblem preserved and scrubbed
    const httpErr = PaymosHttpError.fromProblemInput({
      status: 429,
      code: "rate_limited",
      title: "Too Many Requests",
      detail: `Rate limit hit for ${SYN_SK}`,
      retryAfterSeconds: 30,
    });
    const formattedHttp = formatter({ message: "ignored", path: ["paymosInvoice"] }, { originalError: httpErr });
    assert.equal(formattedHttp.extensions.status, 429);
    assert.equal(formattedHttp.extensions.retryAfterSeconds, 30);
    assert.ok(!formattedHttp.message.includes(SYN_SK));

    // 3) scrubGraphQLResult handles GraphQL execution results, Map/Set/Error/URL/Headers/URLSearchParams, cycles, and diamond DAGs
    const sharedLeaf = { token: SYN_SK, safe: "visible" };
    let dag = sharedLeaf;
    for (let i = 0; i < 14; i += 1) {
      dag = { a: dag, b: dag };
    }
    const execResult = {
      data: {
        dag,
        map: new Map([[SYN_SK, SYN_WHSEC]]),
        set: new Set([`Bearer ${SYN_SK}`]),
        url: new URL(`https://user:${SYN_SK}@api.paymos.io/v1/invoices?token=${SYN_WHSEC}`),
        params: new URLSearchParams({ secret: SYN_WHSEC, limit: "5" }),
        headers: new Headers({ Authorization: `HMAC-SHA256 ${PK_TEST}:RawSigSecret123456==` }),
      },
      errors: [
        {
          message: `Cannot query field ${SYN_SK}`,
          locations: [{ line: 1, column: 3 }],
          extensions: { leak: SYN_WHSEC, stacktrace: ["secret frame"] },
        },
      ],
      extensions: {
        trace: new Error(`Trace ${SYN_SK}`),
      },
    };
    execResult.data.cycle = execResult.data;

    const t0 = performance.now();
    const scrubbed = scrubGraphQLResult(execResult);
    const elapsedMs = performance.now() - t0;
    assert.ok(elapsedMs < 100, `Expected O(V+E) scrubGraphQLResult, got ${elapsedMs.toFixed(2)}ms`);

    const [firstErr] = scrubbed.errors;
    assert.ok(!firstErr.message.includes(SYN_SK));
    assert.equal(firstErr.extensions.stacktrace, undefined);
    assert.equal(scrubbed.data.cycle, "[Circular]");
    const dump = JSON.stringify({
      errors: scrubbed.errors,
      extensions: scrubbed.extensions,
      headers: scrubbed.data.headers,
      url: scrubbed.data.url,
      params: scrubbed.data.params.toString(),
      map: [...scrubbed.data.map.entries()],
      set: [...scrubbed.data.set.values()],
    });
    assert.ok(!dump.includes(SYN_SK));
    assert.ok(!dump.includes(SYN_WHSEC));
    assert.ok(!dump.includes("RawSigSecret123456=="));

    // 4) PaymosPothosPlugin registration & wrapResolve scrubbing
    const registeredPlugins = new Map();
    const MockCtor = {
      registerPlugin(name, plugin) {
        registeredPlugins.set(name, plugin);
      },
    };
    assert.equal(registerPaymosPlugin(MockCtor), PAYMOS_POTHOS_PLUGIN_NAME);
    assert.equal(registeredPlugins.get(PAYMOS_POTHOS_PLUGIN_NAME), PaymosPothosPlugin);

    const pluginBuilder = createMockPothosBuilder({
      paymos: { autoRegisterSchema: true, scrubErrors: true, scrubStringOutputs: true },
    });
    const plugin = new PaymosPothosPlugin({ builder: pluginBuilder });
    plugin.beforeBuild();
    assert.ok(pluginBuilder.queries.has("paymosServerTime"));

    const wrappedErr = plugin.wrapResolve(() => {
      throw new Error(`Leaked ${SYN_SK}`);
    }, {});
    assert.throws(
      () => wrappedErr({}, {}, {}, {}),
      (err) => err instanceof PaymosGraphQLError && !err.message.includes(SYN_SK),
    );

    const wrappedStr = plugin.wrapResolve(async () => `Bearer ${SYN_SK}`, {});
    const safeOut = await wrappedStr({}, {}, {}, {});
    assert.ok(!safeOut.includes(SYN_SK));
    assert.ok(safeOut.includes("[REDACTED]"));

    const prob = formatPaymosProblem(new Error(`hidden ${SYN_SK}`));
    assert.equal(prob.detail, "Paymos operation failed.");
  });
});
