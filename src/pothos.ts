/**
 * Zero-runtime-dependency Pothos GraphQL v4 plugin & Paymos payments schema toolkit.
 *
 * Design & security invariants:
 * - ZERO runtime or `.d.ts` imports of `@pothos/core` or `graphql` — pure structural
 *   types compatible with `@pothos/core@^4.0.0` + `graphql@^16.0.0` under
 *   `--strict --exactOptionalPropertyTypes --skipLibCheck false`.
 * - Registers canonical Paymos enums (`PaymosInvoiceStatus`, `PaymosAssetCode`,
 *   `PaymosDepositNetwork`, `PaymosWithdrawalNetwork`, `PaymosPaymentChannelStatus`,
 *   `PaymosRefundMode`, `PaymosWithdrawalStatus`, `PaymosChannelDepositStatus`),
 *   object types (string-only monetary fields, fail-closed `hostedCheckoutUrl` bound to
 *   `invoice_id`, RFC 9457 `PaymosProblem` with static safe `detail`), input types,
 *   11 queries, and 7 mutations onto any Pothos v4 `SchemaBuilder`.
 * - Documents gold-backed `XAUT` strictly as an ERC20-only gold-backed token (never a stablecoin).
 * - Provides `createPaymosErrorFormatter`, `scrubGraphQLResult`, `PaymosGraphQLError`,
 *   `PaymosPothosPlugin`, and `registerPaymosPlugin`.
 */

import {
  getPaymosHttpErrorCategory,
  PAYMOS_PROBLEM_TYPE_BASE,
  type PaymosCryptoAsset,
  type PaymosCurrency,
  type PaymosDepositNetwork,
  type PaymosHttpErrorCategory,
  type PaymosInvoiceStatus,
  type PaymosPaymentChannelStatus,
  type PaymosRefundMode,
  type PaymosWithdrawalNetwork,
  type PaymosWithdrawalStatus,
} from "./catalog.js";
import { validatePaymosCheckoutUrl } from "./checkoutUrl.js";
import { PaymosClient } from "./client.js";
import {
  createProblemDetails,
  MAX_PROBLEM_STRING_LENGTH,
  PaymosHttpError,
  PaymosPartitionConflictError,
  PaymosStateError,
  validateProblemTypeUri,
  type ProblemDetailsData,
  type ProblemErrorItem,
} from "./problemDetails.js";
import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  isWellFormedUtf8String,
  REDACTED,
  redactAndTruncate,
  redactObject,
  redactSecrets,
  sanitizeForDisplay,
  toAsciiLowerCase,
} from "./redactor.js";
import type {
  CreatePaymosInvoiceInput,
  CreatePaymosPaymentChannelInput,
  CreatePaymosRefundInput,
  CreatePaymosWithdrawalInput,
  ListPaymosInvoicesQuery,
  ListPaymosInvoicesResult,
  ListPaymosPaymentChannelDepositsQuery,
  ListPaymosPaymentChannelDepositsResult,
  ListPaymosPaymentChannelsQuery,
  ListPaymosPaymentChannelsResult,
  ListPaymosRefundsQuery,
  ListPaymosRefundsResult,
  ListPaymosWithdrawalsQuery,
  ListPaymosWithdrawalsResult,
  PaymosAssetBalance,
  PaymosInvoiceOrderInfo,
  PaymosInvoicePaymentInfo,
  PaymosInvoiceProductItem,
  PaymosInvoiceState,
  PaymosInvoiceTransferInfo,
  PaymosPaymentChannelDepositFeedBlockage,
  PaymosPaymentChannelDepositRecord,
  PaymosPaymentChannelNetworkInfo,
  PaymosPaymentChannelRecord,
  PaymosPaymentChannelTokenInfo,
  PaymosRefundRecord,
  PaymosSystemTimeResult,
  PaymosWithdrawalRecord,
} from "./types.js";

/** Canonical Pothos v4 plugin registry name for {@link PaymosPothosPlugin}. */
export const PAYMOS_POTHOS_PLUGIN_NAME = "paymos" as const;

const INT32_MIN = -2_147_483_648;
const INT32_MAX = 2_147_483_647;
const PRINTABLE_ASCII_URL_RE = /^[\x21-\x7e]{1,2048}$/;

const STRIPPED_EXTENSION_KEYS_LOWER: ReadonlySet<string> = new Set([
  "stack",
  "stacktrace",
  "exception",
  "originalerror",
  "original_error",
  "cause",
]);

/** GraphQL context shape carrying an optional {@link PaymosClient}. */
export interface PaymosGraphQLContext {
  readonly paymos?: PaymosClient | undefined;
}

/** Structural subset of Pothos v4 `ConfigStore` used for root/duplicate checks. */
export interface PothosConfigStoreLike {
  hasConfig(ref: string): boolean;
}

/**
 * Structural Pothos v4 `SchemaBuilder` interface compatible with any
 * `new SchemaBuilder<Types>(...)` instance from `@pothos/core@^4.0.0` without
 * importing `@pothos/core` or `graphql`.
 */
export interface PothosSchemaBuilderLike {
  readonly configStore?: PothosConfigStoreLike | undefined;
  readonly options?: object | undefined;
  // Method syntax preserves TypeScript bivariance so any generic SchemaBuilder<Types> matches cleanly.
  enumType(...args: any[]): unknown;
  objectRef(...args: any[]): unknown;
  inputType(...args: any[]): unknown;
  queryType(...args: any[]): unknown;
  queryFields(...args: any[]): unknown;
  mutationType(...args: any[]): unknown;
  mutationFields(...args: any[]): unknown;
}

/** Structural Pothos v4 `SchemaBuilder` constructor with static `registerPlugin`. */
export interface PothosSchemaBuilderConstructorLike {
  registerPlugin(name: string, plugin: unknown, normalizeOptions?: unknown): void;
}

/** Structural GraphQL error location (`{ line, column }`). */
export interface PothosGraphQLSourceLocation {
  readonly line: number;
  readonly column: number;
}

/** Structural GraphQL formatted error matching `GraphQLFormattedError` from `graphql@^16` even under `exactOptionalPropertyTypes: true`. */
export interface PothosGraphQLFormattedError {
  readonly message: string;
  readonly locations?: readonly PothosGraphQLSourceLocation[];
  readonly path?: readonly (string | number)[];
  readonly extensions?: Readonly<Record<string, unknown>>;
}

/** Structural GraphQL error input accepted by {@link createPaymosErrorFormatter}. */
export interface PothosGraphQLErrorLike {
  readonly message?: unknown;
  readonly locations?: readonly PothosGraphQLSourceLocation[] | undefined;
  readonly path?: readonly (string | number)[] | undefined;
  readonly extensions?: Readonly<Record<string, unknown>> | undefined;
  readonly originalError?: unknown;
  toJSON?: () => PothosGraphQLFormattedError;
}

/** Structural GraphQL execution result matching `ExecutionResult` from `graphql@^16`. */
export interface PothosGraphQLExecutionResult<
  TData = Record<string, unknown> | null,
> {
  readonly data?: TData | undefined;
  readonly errors?: readonly PothosGraphQLErrorLike[] | undefined;
  readonly extensions?: Readonly<Record<string, unknown>> | undefined;
}

/** RFC 9457 Problem object exposed by the `PaymosProblem` GraphQL type and error extensions. */
export interface PaymosProblemGraphQLObject {
  readonly type: string;
  readonly title: string;
  readonly status: number;
  readonly detail: string;
  readonly code: string;
  readonly category?: PaymosHttpErrorCategory | undefined;
  readonly field?: string | null | undefined;
  readonly instance?: string | undefined;
  readonly traceId?: string | undefined;
  readonly retryAfterSeconds?: number | undefined;
  readonly errors?: readonly ProblemErrorItem[] | undefined;
}

/** Extensions attached to {@link PaymosGraphQLError}. */
export interface PaymosGraphQLErrorExtensions {
  readonly code: string;
  readonly status: number;
  readonly category?: PaymosHttpErrorCategory | undefined;
  readonly retryAfterSeconds?: number | undefined;
  readonly paymosProblem: PaymosProblemGraphQLObject;
}

/** GraphQL operation kind passed to {@link PaymosPothosAuthorizeFn}. */
export type PaymosPothosOperation = "query" | "mutation";

/** Privilege scope passed to {@link PaymosPothosAuthorizeFn}. */
export type PaymosPothosScope = "payment" | "refund" | "payout";

/** Action metadata passed to {@link PaymosPothosAuthorizeFn} before any Paymos resolver runs. */
export interface PaymosPothosAction {
  readonly fieldName: string;
  readonly operation: PaymosPothosOperation;
  readonly scope: PaymosPothosScope;
}

/**
 * Authorization callback required by {@link registerPaymosSchema}.
 *
 * Invoked BEFORE argument validation, client resolution, and any Paymos Merchant API call.
 * Return `false` or throw to fail closed with a safe `PaymosGraphQLError` (HTTP 403 `forbidden`,
 * or preserve 401/403 if throwing an explicit `PaymosGraphQLError`).
 */
export type PaymosPothosAuthorizeFn<TContext = unknown> = (
  action: PaymosPothosAction,
  context: TContext,
) => boolean | void | Promise<boolean | void>;

/** Options for {@link registerPaymosSchema}. */
export interface RegisterPaymosSchemaOptions {
  /**
   * Required authorization hook invoked BEFORE resolving the Paymos client or calling any
   * Paymos Merchant API endpoint. Omitting `authorize` fails closed with `TypeError`.
   */
  readonly authorize: PaymosPothosAuthorizeFn;
  /**
   * Optional injected {@link PaymosClient} (also aliased as `PaymosServerClient`).
   * When omitted, resolvers read `ctx.paymos` (or call `getClient(ctx)` if provided).
   */
  readonly client?: PaymosClient | undefined;
  /** Optional custom context extractor returning a {@link PaymosClient} per GraphQL request. */
  readonly getClient?: ((context: unknown) => PaymosClient | null | undefined) | undefined;
  /** Additional secrets to scrub from GraphQL error messages and problem extensions. */
  readonly secrets?: readonly (string | null | undefined)[] | undefined;
  /** Register Paymos root queries (default: `true`). */
  readonly includeQueries?: boolean | undefined;
  /** Register Paymos root mutations (default: `true`). */
  readonly includeMutations?: boolean | undefined;
  /**
   * Opt-in flag to mount refund GraphQL fields (`paymosRefund`, `paymosRefunds`,
   * `createPaymosRefund`). Defaults to `false`.
   */
  readonly enableRefunds?: boolean | undefined;
  /**
   * Opt-in flag to mount payout & balance GraphQL fields (`paymosBalances`,
   * `paymosWithdrawal`, `paymosWithdrawals`, `createPaymosWithdrawal`,
   * `cancelPaymosWithdrawal`). Defaults to `false`.
   */
  readonly enablePayouts?: boolean | undefined;
  /**
   * Automatically initialize root `Query` / `Mutation` types on the builder when not yet
   * registered (`configStore.hasConfig("Query" | "Mutation") === false`). Default: `true`.
   */
  readonly ensureRootTypes?: boolean | undefined;
}

/** Options for {@link createPaymosErrorFormatter}. */
export interface PaymosErrorFormatterOptions {
  /** Additional explicit secrets to scrub across messages and extensions. */
  readonly secrets?: readonly (string | null | undefined)[] | undefined;
  /**
   * Mask unexpected non-Paymos, non-GraphQL-validation errors to a static safe message
   * (`"Internal server error."`) so raw internal details never leak to clients. Default: `true`.
   */
  readonly maskUnexpectedErrors?: boolean | undefined;
  /** Include RFC 9457 `paymosProblem` inside `extensions` (default: `true`). */
  readonly includeProblemExtension?: boolean | undefined;
}

/** Options accepted by {@link PaymosPothosPlugin} via `builder.options.paymos`. */
export interface PaymosPothosPluginOptions
  extends Omit<RegisterPaymosSchemaOptions, "authorize"> {
  /**
   * Authorization hook required whenever `autoRegisterSchema: true`.
   * May be omitted when using `PaymosPothosPlugin` strictly in `scrubErrors`-only mode
   * (`autoRegisterSchema` omitted or `false`).
   */
  readonly authorize?: PaymosPothosAuthorizeFn | undefined;
  /**
   * Automatically invoke {@link registerPaymosSchema} during Pothos `beforeBuild()`
   * when the plugin is enabled on `new SchemaBuilder({ plugins: ["paymos"], paymos: ... })`.
   * Requires `authorize` when `true`. Default: `false` (explicit `registerPaymosSchema(builder, { authorize })` remains preferred).
   */
  readonly autoRegisterSchema?: boolean | undefined;
  /**
   * Wrap field resolvers to scrub accidental credentials from thrown errors into
   * {@link PaymosGraphQLError}. Default: `true`.
   */
  readonly scrubErrors?: boolean | undefined;
  /**
   * Wrap field resolvers to scrub accidental credentials from returned string values.
   * Default: `false`.
   */
  readonly scrubStringOutputs?: boolean | undefined;
}

/** References and canonical names returned by {@link registerPaymosSchema}. */
export interface PaymosRegisteredSchema {
  readonly enums: Readonly<{
    PaymosInvoiceStatus: unknown;
    PaymosAssetCode: unknown;
    PaymosDepositNetwork: unknown;
    PaymosWithdrawalNetwork: unknown;
    PaymosPaymentChannelStatus: unknown;
    PaymosRefundMode: unknown;
    PaymosWithdrawalStatus: unknown;
    PaymosChannelDepositStatus: unknown;
  }>;
  readonly objects: Readonly<{
    PaymosInvoiceProduct: unknown;
    PaymosInvoiceOrder: unknown;
    PaymosInvoiceTransfer: unknown;
    PaymosInvoicePayment: unknown;
    PaymosInvoice: unknown;
    PaymosInvoiceList: unknown;
    PaymosPaymentChannelToken: unknown;
    PaymosPaymentChannelNetwork: unknown;
    PaymosPaymentChannel: unknown;
    PaymosPaymentChannelList: unknown;
    PaymosChannelDepositBlockage: unknown;
    PaymosChannelDeposit: unknown;
    PaymosChannelDepositList: unknown;
    PaymosBalance: unknown;
    PaymosWithdrawal: unknown;
    PaymosWithdrawalList: unknown;
    PaymosRefund: unknown;
    PaymosRefundList: unknown;
    PaymosServerTime: unknown;
    PaymosProblemErrorItem: unknown;
    PaymosProblem: unknown;
  }>;
  readonly inputs: Readonly<{
    PaymosInvoiceProductInput: unknown;
    CreatePaymosInvoiceInput: unknown;
    PaymosInvoicesFilterInput: unknown;
    ConfirmPaymosInvoicePaymentInput: unknown;
    CancelPaymosInvoiceInput: unknown;
    CreatePaymosPaymentChannelInput: unknown;
    PaymosPaymentChannelsFilterInput: unknown;
    PaymosChannelDepositsFilterInput: unknown;
    CreatePaymosWithdrawalInput: unknown;
    PaymosWithdrawalsFilterInput: unknown;
    CancelPaymosWithdrawalInput: unknown;
    CreatePaymosRefundInput: unknown;
    PaymosRefundsFilterInput: unknown;
  }>;
  readonly queries: readonly string[];
  readonly mutations: readonly string[];
}

interface InternalImplementableObjectRef<T> {
  implement(options: {
    readonly description?: string | undefined;
    readonly fields: (t: InternalObjectFieldBuilder<T>) => Record<string, unknown>;
  }): unknown;
}

interface InternalFieldOptions<TParent, TArgs = Record<string, unknown>> {
  readonly type?: unknown;
  readonly nullable?: boolean | { readonly list: boolean; readonly items: boolean } | undefined;
  readonly description?: string | undefined;
  readonly args?: Record<string, unknown> | undefined;
  readonly resolve?: (
    parent: TParent,
    args: TArgs,
    context: unknown,
    info: unknown,
  ) => unknown;
}

interface InternalArgBuilder {
  (options: {
    readonly type: unknown;
    readonly required?: boolean | { readonly list: boolean; readonly items: boolean } | undefined;
    readonly description?: string | undefined;
  }): unknown;
  string(options?: {
    readonly required?: boolean | undefined;
    readonly description?: string | undefined;
  }): unknown;
  int(options?: {
    readonly required?: boolean | undefined;
    readonly description?: string | undefined;
  }): unknown;
  float(options?: {
    readonly required?: boolean | undefined;
    readonly description?: string | undefined;
  }): unknown;
  boolean(options?: {
    readonly required?: boolean | undefined;
    readonly description?: string | undefined;
  }): unknown;
}

interface InternalObjectFieldBuilder<TParent> {
  readonly arg: InternalArgBuilder;
  string(options?: InternalFieldOptions<TParent>): unknown;
  int(options?: InternalFieldOptions<TParent>): unknown;
  float(options?: InternalFieldOptions<TParent>): unknown;
  boolean(options?: InternalFieldOptions<TParent>): unknown;
  field(options: InternalFieldOptions<TParent>): unknown;
}

interface InternalInputFieldBuilder {
  string(options?: {
    readonly required?: boolean | undefined;
    readonly description?: string | undefined;
  }): unknown;
  int(options?: {
    readonly required?: boolean | undefined;
    readonly description?: string | undefined;
  }): unknown;
  float(options?: {
    readonly required?: boolean | undefined;
    readonly description?: string | undefined;
  }): unknown;
  boolean(options?: {
    readonly required?: boolean | undefined;
    readonly description?: string | undefined;
  }): unknown;
  field(options: {
    readonly type: unknown;
    readonly required?: boolean | { readonly list: boolean; readonly items: boolean } | undefined;
    readonly description?: string | undefined;
  }): unknown;
}

interface InternalBuilder {
  readonly configStore?: PothosConfigStoreLike | undefined;
  enumType(
    name: string,
    options: {
      readonly description?: string | undefined;
      readonly values: Readonly<
        Record<string, { readonly value: string; readonly description?: string | undefined }>
      >;
    },
  ): unknown;
  objectRef<T>(name: string): InternalImplementableObjectRef<T>;
  inputType(
    name: string,
    options: {
      readonly description?: string | undefined;
      readonly fields: (t: InternalInputFieldBuilder) => Record<string, unknown>;
    },
  ): unknown;
  queryType(options: Record<string, unknown>): unknown;
  queryFields(
    fields: (t: InternalObjectFieldBuilder<unknown>) => Record<string, unknown>,
  ): void;
  mutationType(options: Record<string, unknown>): unknown;
  mutationFields(
    fields: (t: InternalObjectFieldBuilder<unknown>) => Record<string, unknown>,
  ): void;
}

function isRecordObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function toSafeInt32(value: unknown): number | null {
  if (typeof value === "number" && Number.isSafeInteger(value)) {
    if (value >= INT32_MIN && value <= INT32_MAX) return value;
    return null;
  }
  if (typeof value === "string" && /^-?(?:0|[1-9]\d{0,9})$/.test(value)) {
    const parsed = Number(value);
    if (Number.isSafeInteger(parsed) && parsed >= INT32_MIN && parsed <= INT32_MAX) {
      return parsed;
    }
  }
  return null;
}

function toSafeHttpsUrl(value: unknown): string | null {
  if (typeof value !== "string" || value.length === 0) return null;
  if (
    !value.startsWith("https://") ||
    !PRINTABLE_ASCII_URL_RE.test(value) ||
    containsControlChar(value) ||
    !isWellFormedUtf8String(value) ||
    containsAnchoredSecretPrefix(value) ||
    redactSecrets(value) !== value
  ) {
    return null;
  }
  try {
    const parsed = new URL(value);
    if (
      parsed.protocol !== "https:" ||
      parsed.hostname === "" ||
      parsed.username !== "" ||
      parsed.password !== ""
    ) {
      return null;
    }
    return value;
  } catch {
    return null;
  }
}

function normalizePaymosProblemObject(
  problem: ProblemDetailsData,
  secrets?: readonly (string | null | undefined)[],
  retryAfterSeconds?: number | undefined,
): PaymosProblemGraphQLObject {
  const status =
    Number.isInteger(problem.status) && problem.status >= 400 && problem.status <= 599
      ? problem.status
      : 500;
  const code =
    typeof problem.code === "string" && /^[a-z0-9_.-]{1,64}$/.test(problem.code)
      ? problem.code
      : getPaymosHttpErrorCategory(status) ?? "internal_error";
  const category = problem.category ?? getPaymosHttpErrorCategory(status);
  const title =
    (typeof problem.title === "string" ? redactAndTruncate(problem.title, 128, secrets) : "") ||
    "Error";
  const detail =
    (typeof problem.detail === "string"
      ? redactAndTruncate(problem.detail, MAX_PROBLEM_STRING_LENGTH, secrets)
      : "") || "Request failed.";
  const typeUri =
    problem.type === undefined
      ? `${PAYMOS_PROBLEM_TYPE_BASE}${code}`
      : typeof problem.type === "string"
        ? validateProblemTypeUri(problem.type, secrets) ?? "about:blank"
        : "about:blank";

  const safeItems: readonly ProblemErrorItem[] | undefined =
    Array.isArray(problem.errors) && problem.errors.length > 0
      ? (() => {
          const validItems: ProblemErrorItem[] = [];
          for (const rawItem of problem.errors) {
            if (!isRecordObject(rawItem)) continue;
            const item = rawItem as Partial<ProblemErrorItem>;
            validItems.push(
              Object.freeze({
                code:
                  typeof item.code === "string" && /^[a-z0-9_.-]{1,64}$/.test(item.code)
                    ? item.code
                    : "invalid",
                ...(item.field !== undefined
                  ? {
                      field:
                        item.field === null || typeof item.field !== "string"
                          ? null
                          : redactAndTruncate(item.field, 128, secrets) || null,
                    }
                  : {}),
                message:
                  (typeof item.message === "string"
                    ? redactAndTruncate(item.message, 256, secrets)
                    : "") || "Validation error.",
              }),
            );
          }
          return validItems.length > 0 ? Object.freeze(validItems) : undefined;
        })()
      : undefined;

  const safeRetryAfter =
    typeof retryAfterSeconds === "number" &&
    Number.isFinite(retryAfterSeconds) &&
    retryAfterSeconds >= 0
      ? Math.min(86_400, Math.trunc(retryAfterSeconds))
      : undefined;

  return Object.freeze({
    type: typeUri,
    title,
    status,
    detail,
    code,
    ...(category !== undefined ? { category } : {}),
    ...(problem.field !== undefined
      ? {
          field:
            problem.field === null ? null : redactAndTruncate(problem.field, 128, secrets) || null,
        }
      : {}),
    ...(typeof problem.instance === "string" && problem.instance.length > 0
      ? { instance: sanitizeForDisplay(problem.instance, secrets) }
      : {}),
    ...(typeof problem.trace_id === "string" && problem.trace_id.length > 0
      ? { traceId: redactAndTruncate(problem.trace_id, 128, secrets) }
      : {}),
    ...(safeRetryAfter !== undefined ? { retryAfterSeconds: safeRetryAfter } : {}),
    ...(safeItems !== undefined ? { errors: safeItems } : {}),
  });
}

function buildStaticProblemObject(params: {
  readonly status: number;
  readonly code: string;
  readonly title: string;
  readonly detail: string;
  readonly secrets?: readonly (string | null | undefined)[] | undefined;
}): PaymosProblemGraphQLObject {
  const created = createProblemDetails({
    status: params.status,
    code: params.code,
    title: params.title,
    detail: params.detail,
    secrets: params.secrets,
  });
  return normalizePaymosProblemObject(created, params.secrets);
}

/**
 * GraphQL-safe Paymos error carrying RFC 9457 `extensions.paymosProblem` with static safe
 * details and scrubbed messages (never exposing API keys, signing secrets, or stack traces).
 */
export class PaymosGraphQLError extends Error {
  readonly extensions: PaymosGraphQLErrorExtensions;

  constructor(
    problem: PaymosProblemGraphQLObject,
    secrets?: readonly (string | null | undefined)[],
  ) {
    const safeMsg =
      redactAndTruncate(problem.detail || problem.title, MAX_PROBLEM_STRING_LENGTH, secrets) ||
      "Paymos operation failed.";
    super(safeMsg);
    this.name = "PaymosGraphQLError";
    this.extensions = Object.freeze({
      code: problem.code,
      status: problem.status,
      ...(problem.category !== undefined ? { category: problem.category } : {}),
      ...(problem.retryAfterSeconds !== undefined
        ? { retryAfterSeconds: problem.retryAfterSeconds }
        : {}),
      paymosProblem: problem,
    });
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/**
 * Maps any thrown Paymos or unexpected error into a sanitized RFC 9457
 * {@link PaymosProblemGraphQLObject} using strictly static safe `detail` strings
 * for non-RFC-9457 exceptions (never forwarding raw `err.message`).
 */
export function formatPaymosProblem(
  err: unknown,
  secrets?: readonly (string | null | undefined)[],
): PaymosProblemGraphQLObject {
  if (err instanceof PaymosGraphQLError) {
    return normalizePaymosProblemObject(
      {
        type: err.extensions.paymosProblem.type,
        title: err.extensions.paymosProblem.title,
        status: err.extensions.paymosProblem.status,
        detail: err.extensions.paymosProblem.detail,
        code: err.extensions.paymosProblem.code,
        ...(err.extensions.paymosProblem.category !== undefined
          ? { category: err.extensions.paymosProblem.category }
          : {}),
        ...(err.extensions.paymosProblem.field !== undefined
          ? { field: err.extensions.paymosProblem.field }
          : {}),
        ...(err.extensions.paymosProblem.instance !== undefined
          ? { instance: err.extensions.paymosProblem.instance }
          : {}),
        ...(err.extensions.paymosProblem.traceId !== undefined
          ? { trace_id: err.extensions.paymosProblem.traceId }
          : {}),
        ...(err.extensions.paymosProblem.errors !== undefined
          ? { errors: err.extensions.paymosProblem.errors }
          : {}),
      },
      secrets,
      err.extensions.paymosProblem.retryAfterSeconds,
    );
  }
  if (err instanceof PaymosHttpError) {
    return normalizePaymosProblemObject(err.problemDetails, secrets, err.retryAfterSeconds);
  }
  if (err instanceof PaymosPartitionConflictError) {
    return buildStaticProblemObject({
      status: 409,
      code: err.code,
      title: "Conflict",
      detail: "Paymos environment partition mismatch between live and sandbox records.",
      secrets,
    });
  }
  if (err instanceof PaymosStateError) {
    return buildStaticProblemObject({
      status: 400,
      code: err.code,
      title: "Invalid State",
      detail: "Paymos invoice or domain state failed validation.",
      secrets,
    });
  }
  if (err instanceof RangeError || err instanceof TypeError) {
    const rawMsg = typeof err.message === "string" ? err.message : "";
    if (rawMsg.includes("Payout key") || rawMsg.includes("rk_live_*")) {
      return buildStaticProblemObject({
        status: 403,
        code: "payout_key_required",
        title: "Forbidden",
        detail: "This Paymos operation requires a Payout API key (rk_live_* or rk_test_*).",
        secrets,
      });
    }
    if (rawMsg.includes("Payment key") || rawMsg.includes("pk_live_*")) {
      return buildStaticProblemObject({
        status: 403,
        code: "payment_key_required",
        title: "Forbidden",
        detail: "This Paymos operation requires a Payment API key (pk_live_* or pk_test_*).",
        secrets,
      });
    }
    return buildStaticProblemObject({
      status: 400,
      code: "validation_failed",
      title: "Bad Request",
      detail: "Paymos request parameters failed validation.",
      secrets,
    });
  }
  return buildStaticProblemObject({
    status: 500,
    code: "internal_error",
    title: "Internal Server Error",
    detail: "Paymos operation failed.",
    secrets,
  });
}

function toPaymosGraphQLError(
  err: unknown,
  secrets?: readonly (string | null | undefined)[],
): PaymosGraphQLError {
  if (err instanceof PaymosGraphQLError) {
    return new PaymosGraphQLError(formatPaymosProblem(err, secrets), secrets);
  }
  return new PaymosGraphQLError(formatPaymosProblem(err, secrets), secrets);
}

function resolveSafeHostedCheckoutUrl(
  invoice: PaymosInvoiceState,
  secrets?: readonly (string | null | undefined)[],
): string | null {
  const candidate = invoice.hosted_checkout_url ?? invoice.payment_url;
  if (candidate === undefined || candidate === null) return null;
  const check = validatePaymosCheckoutUrl(candidate, invoice.invoice_id);
  if (!check.valid) {
    throw new PaymosGraphQLError(
      buildStaticProblemObject({
        status: 502,
        code: "invalid_checkout_url",
        title: "Bad Gateway",
        detail: "Hosted Checkout URL failed Paymos origin and invoice binding validation.",
        secrets,
      }),
      secrets,
    );
  }
  return check.url;
}

function resolveSafePaymentUrl(
  invoice: PaymosInvoiceState,
  secrets?: readonly (string | null | undefined)[],
): string | null {
  const candidate = invoice.payment_url ?? invoice.hosted_checkout_url;
  if (candidate === undefined || candidate === null) return null;
  const check = validatePaymosCheckoutUrl(candidate, invoice.invoice_id);
  if (!check.valid) {
    throw new PaymosGraphQLError(
      buildStaticProblemObject({
        status: 502,
        code: "invalid_checkout_url",
        title: "Bad Gateway",
        detail: "Payment URL failed Paymos origin and invoice binding validation.",
        secrets,
      }),
      secrets,
    );
  }
  return check.url;
}

function sanitizeGraphQLLocations(
  rawLocations: unknown,
): readonly PothosGraphQLSourceLocation[] | undefined {
  if (!Array.isArray(rawLocations) || rawLocations.length === 0) return undefined;
  const out: PothosGraphQLSourceLocation[] = [];
  for (const item of rawLocations.slice(0, 64)) {
    if (!isRecordObject(item)) continue;
    const line = item.line;
    const column = item.column;
    if (
      typeof line === "number" &&
      Number.isSafeInteger(line) &&
      line >= 1 &&
      typeof column === "number" &&
      Number.isSafeInteger(column) &&
      column >= 1
    ) {
      out.push(Object.freeze({ line, column }));
    }
  }
  return out.length > 0 ? Object.freeze(out) : undefined;
}

function sanitizeGraphQLPath(
  rawPath: unknown,
  secrets?: readonly (string | null | undefined)[],
): readonly (string | number)[] | undefined {
  if (!Array.isArray(rawPath) || rawPath.length === 0) return undefined;
  const out: (string | number)[] = [];
  for (const seg of rawPath.slice(0, 128)) {
    if (typeof seg === "number" && Number.isSafeInteger(seg) && seg >= 0) {
      out.push(seg);
    } else if (typeof seg === "string") {
      out.push(redactAndTruncate(seg, 128, secrets) || REDACTED);
    }
  }
  return out.length > 0 ? Object.freeze(out) : undefined;
}

function stripDebugKeysRecursive(
  node: unknown,
  active: WeakSet<object>,
  memo: WeakMap<object, unknown>,
  depth: number,
  stripPaymosProblem: boolean,
): unknown {
  if (node === null || node === undefined || typeof node !== "object") return node;
  if (depth > 16) return REDACTED;
  if (active.has(node)) return "[Circular]";
  if (!stripPaymosProblem && memo.has(node)) return memo.get(node);
  if (node instanceof Date || node instanceof RegExp) {
    return node;
  }
  active.add(node);
  let result: unknown;
  try {
    if (node instanceof Map) {
      const outMap = new Map<unknown, unknown>();
      for (const [k, v] of node.entries()) {
        if (typeof k === "string") {
          const lower = toAsciiLowerCase(k);
          if (STRIPPED_EXTENSION_KEYS_LOWER.has(lower)) continue;
          if (stripPaymosProblem && lower === "paymosproblem") continue;
        }
        outMap.set(
          stripDebugKeysRecursive(k, active, memo, depth + 1, false),
          stripDebugKeysRecursive(v, active, memo, depth + 1, false),
        );
      }
      result = outMap;
    } else if (node instanceof Set) {
      const outSet = new Set<unknown>();
      for (const entry of node.values()) {
        outSet.add(stripDebugKeysRecursive(entry, active, memo, depth + 1, false));
      }
      result = outSet;
    } else if (Array.isArray(node)) {
      result = node.map((item) => stripDebugKeysRecursive(item, active, memo, depth + 1, false));
    } else {
      const out: Record<string, unknown> = {};
      for (const [key, val] of Object.entries(node as Record<string, unknown>)) {
        if (key === "__proto__" || key === "constructor" || key === "prototype") continue;
        const lower = toAsciiLowerCase(key);
        if (STRIPPED_EXTENSION_KEYS_LOWER.has(lower)) continue;
        if (stripPaymosProblem && lower === "paymosproblem") continue;
        out[key] = stripDebugKeysRecursive(val, active, memo, depth + 1, false);
      }
      result = out;
    }
  } finally {
    active.delete(node);
  }
  if (!stripPaymosProblem) {
    memo.set(node, result);
  }
  return result;
}

function sanitizeGraphQLExtensions(
  rawExtensions: unknown,
  secrets?: readonly (string | null | undefined)[],
  includeProblemExtension = true,
): Record<string, unknown> {
  if (!isRecordObject(rawExtensions)) return {};
  const scrubbed = redactObject(rawExtensions, secrets);
  if (!isRecordObject(scrubbed)) return {};
  const cleaned = stripDebugKeysRecursive(
    scrubbed,
    new WeakSet<object>(),
    new WeakMap<object, unknown>(),
    0,
    !includeProblemExtension,
  );
  return isRecordObject(cleaned) ? cleaned : {};
}

function extractFormattedErrorBase(
  input: PothosGraphQLErrorLike | unknown,
): PothosGraphQLErrorLike {
  if (input === null || typeof input !== "object") {
    return {};
  }
  const errLike = input as PothosGraphQLErrorLike;
  if (typeof errLike.toJSON === "function") {
    try {
      const jsonForm = errLike.toJSON();
      if (isRecordObject(jsonForm)) {
        return {
          message: jsonForm.message,
          ...(jsonForm.locations !== undefined ? { locations: jsonForm.locations } : {}),
          ...(jsonForm.path !== undefined ? { path: jsonForm.path } : {}),
          ...(jsonForm.extensions !== undefined ? { extensions: jsonForm.extensions } : {}),
          ...(errLike.originalError !== undefined ? { originalError: errLike.originalError } : {}),
        };
      }
    } catch {
      // Fall back to direct property reads.
    }
  }
  return errLike;
}

function isKnownPaymosError(err: unknown): boolean {
  return (
    err instanceof PaymosGraphQLError ||
    err instanceof PaymosHttpError ||
    err instanceof PaymosPartitionConflictError ||
    err instanceof PaymosStateError
  );
}

/**
 * Creates a hardened GraphQL error formatter compatible with GraphQL Yoga, Apollo Server v4
 * (`formatError(formattedError, error)`), Mercurius, Envelop, and direct `graphql()` results.
 *
 * Security invariants:
 * - Scrubs all Paymos credentials, auth headers, webhook signatures, and explicit secrets
 *   from `message`, `path`, and `extensions` (including keys, nested objects, URLs, and Maps).
 * - Strips `stack`, `stacktrace`, `exception`, `originalError`, and `cause` from `extensions`.
 * - Maps Paymos errors to canonical RFC 9457 `extensions.paymosProblem`.
 * - Masks unexpected internal errors to static safe messages and static safe `detail` strings
 *   (never leaking raw `err.message` or stack frames).
 */
export function createPaymosErrorFormatter(
  options?: PaymosErrorFormatterOptions,
): (
  formattedError: PothosGraphQLErrorLike | unknown,
  error?: unknown,
) => PothosGraphQLFormattedError {
  const secrets = options?.secrets;
  const maskUnexpectedErrors = options?.maskUnexpectedErrors !== false;
  const includeProblemExtension = options?.includeProblemExtension !== false;

  return function formatPaymosGraphQLError(
    formattedError: PothosGraphQLErrorLike | unknown,
    error?: unknown,
  ): PothosGraphQLFormattedError {
    const base = extractFormattedErrorBase(formattedError);
    const errSource = error !== undefined ? error : formattedError;
    const unwrappedOriginal =
      errSource !== null && typeof errSource === "object" && "originalError" in errSource
        ? (errSource as { readonly originalError?: unknown }).originalError
        : base.originalError;

    const locations = sanitizeGraphQLLocations(base.locations);
    const path = sanitizeGraphQLPath(base.path, secrets);
    const extensions = sanitizeGraphQLExtensions(
      base.extensions,
      secrets,
      includeProblemExtension,
    );

    // 1. Known Paymos domain / HTTP / GraphQL error
    const paymosCandidate = isKnownPaymosError(unwrappedOriginal)
      ? unwrappedOriginal
      : isKnownPaymosError(errSource)
        ? errSource
        : undefined;

    if (paymosCandidate !== undefined) {
      const problem = formatPaymosProblem(paymosCandidate, secrets);
      const safeMessage =
        redactAndTruncate(problem.detail || problem.title, MAX_PROBLEM_STRING_LENGTH, secrets) ||
        "Paymos operation failed.";
      const mergedExt: Record<string, unknown> = {
        ...extensions,
        code: problem.code,
        status: problem.status,
        ...(problem.category !== undefined ? { category: problem.category } : {}),
        ...(problem.retryAfterSeconds !== undefined
          ? { retryAfterSeconds: problem.retryAfterSeconds }
          : {}),
        ...(includeProblemExtension ? { paymosProblem: problem } : {}),
      };
      return Object.freeze({
        message: safeMessage,
        ...(locations !== undefined ? { locations } : {}),
        ...(path !== undefined ? { path } : {}),
        extensions: Object.freeze(mergedExt),
      });
    }

    // 2. Unexpected runtime error wrapped in GraphQLError.originalError (or plain non-GraphQL Error)
    const isUnexpectedOriginal =
      unwrappedOriginal !== undefined && unwrappedOriginal !== null;
    const isRawPlainError =
      !isUnexpectedOriginal &&
      errSource instanceof Error &&
      base.locations === undefined &&
      base.path === undefined &&
      !isRecordObject(base.extensions);

    if (isUnexpectedOriginal || isRawPlainError) {
      const targetErr = isUnexpectedOriginal ? unwrappedOriginal : errSource;
      const problem =
        targetErr instanceof RangeError || targetErr instanceof TypeError
          ? formatPaymosProblem(targetErr, secrets)
          : buildStaticProblemObject({
              status: 500,
              code: "internal_error",
              title: "Internal Server Error",
              detail: "An unexpected error occurred while processing the GraphQL request.",
              secrets,
            });

      const rawBaseMessage = typeof base.message === "string" ? base.message : "";
      const safeMessage = maskUnexpectedErrors
        ? problem.status === 400 || problem.status === 403
          ? problem.detail
          : "Internal server error."
        : redactAndTruncate(rawBaseMessage, MAX_PROBLEM_STRING_LENGTH, secrets) ||
          "Internal server error.";

      const mergedExt: Record<string, unknown> = {
        ...extensions,
        code: problem.code,
        status: problem.status,
        ...(problem.category !== undefined ? { category: problem.category } : {}),
        ...(includeProblemExtension ? { paymosProblem: problem } : {}),
      };

      return Object.freeze({
        message: safeMessage,
        ...(locations !== undefined ? { locations } : {}),
        ...(path !== undefined ? { path } : {}),
        extensions: Object.freeze(mergedExt),
      });
    }

    // 3. GraphQL syntax / validation / formatted error with no underlying runtime exception
    const existingCode =
      typeof extensions.code === "string" && /^[A-Za-z0-9_.-]{1,64}$/.test(extensions.code)
        ? extensions.code
        : undefined;
    const isInternalCode =
      (existingCode !== undefined &&
        toAsciiLowerCase(existingCode) === "internal_server_error") ||
      extensions.status === 500;

    if (isInternalCode) {
      const problem = buildStaticProblemObject({
        status: 500,
        code: "internal_error",
        title: "Internal Server Error",
        detail: "An unexpected error occurred while processing the GraphQL request.",
        secrets,
      });
      const rawMsg = typeof base.message === "string" ? base.message : "";
      const safeMessage = maskUnexpectedErrors
        ? "Internal server error."
        : redactAndTruncate(rawMsg, MAX_PROBLEM_STRING_LENGTH, secrets) ||
          "Internal server error.";
      const mergedExt: Record<string, unknown> = {
        ...extensions,
        code: existingCode ?? "INTERNAL_SERVER_ERROR",
        status: 500,
        ...(problem.category !== undefined ? { category: problem.category } : {}),
        ...(includeProblemExtension ? { paymosProblem: problem } : {}),
      };
      return Object.freeze({
        message: safeMessage,
        ...(locations !== undefined ? { locations } : {}),
        ...(path !== undefined ? { path } : {}),
        extensions: Object.freeze(mergedExt),
      });
    }

    const rawMsg = typeof base.message === "string" ? base.message : "GraphQL request failed.";
    const scrubbedMessage =
      redactAndTruncate(rawMsg, MAX_PROBLEM_STRING_LENGTH, secrets) || "GraphQL request failed.";

    if (includeProblemExtension) {
      if (isRecordObject(extensions.paymosProblem)) {
        extensions.paymosProblem = normalizePaymosProblemObject(
          extensions.paymosProblem as unknown as ProblemDetailsData,
          secrets,
        );
      } else {
        const problem = buildStaticProblemObject({
          status: 400,
          code: existingCode ? existingCode.toLowerCase() : "graphql_error",
          title: "GraphQL Error",
          detail: "GraphQL request validation or execution failed.",
          secrets,
        });
        extensions.paymosProblem = problem;
      }
    }

    return Object.freeze({
      message: scrubbedMessage,
      ...(locations !== undefined ? { locations } : {}),
      ...(path !== undefined ? { path } : {}),
      ...(Object.keys(extensions).length > 0 ? { extensions: Object.freeze(extensions) } : {}),
    });
  };
}

function isGraphQLExecutionResultLike(value: unknown): value is PothosGraphQLExecutionResult {
  if (!isRecordObject(value)) return false;
  const hasErrors = Array.isArray(value.errors);
  const hasData = Object.prototype.hasOwnProperty.call(value, "data");
  const hasExtensions = Object.prototype.hasOwnProperty.call(value, "extensions");
  if (!hasErrors && !hasData) return false;
  for (const key of Object.keys(value)) {
    if (key !== "data" && key !== "errors" && key !== "extensions") {
      return false;
    }
  }
  return hasErrors || hasData || hasExtensions;
}

/**
 * Deeply scrubs accidental credentials across GraphQL execution results (`{ data, errors, extensions }`),
 * GraphQL errors, extensions, and arbitrary nested payloads (`Map`, `Set`, `Error`, `URL`,
 * `URLSearchParams`, `Headers`, object keys, circular references -> `"[Circular]"`,
 * depth > 16 -> `"[REDACTED]"`, diamond DAGs in strictly `O(V + E)` time).
 */
export function scrubGraphQLResult<T>(
  value: T,
  secrets?: readonly (string | null | undefined)[],
): T {
  if (value === null || value === undefined) return value;
  if (typeof value === "string") {
    return redactSecrets(value, secrets) as T;
  }
  if (typeof value !== "object") {
    return value;
  }

  if (isGraphQLExecutionResultLike(value)) {
    const formatter = createPaymosErrorFormatter({
      secrets,
      maskUnexpectedErrors: true,
      includeProblemExtension: true,
    });
    const out: Record<string, unknown> = {};
    if (Object.prototype.hasOwnProperty.call(value, "data")) {
      out.data = redactObject(value.data, secrets);
    }
    if (Array.isArray(value.errors)) {
      out.errors = value.errors.map((errItem) => formatter(errItem));
    }
    if (Object.prototype.hasOwnProperty.call(value, "extensions")) {
      out.extensions = redactObject(value.extensions, secrets);
    }
    return out as T;
  }

  return redactObject(value, secrets);
}

function assertValidPothosBuilder(builder: unknown): asserts builder is InternalBuilder {
  if (!isRecordObject(builder)) {
    throw new TypeError("registerPaymosSchema requires a Pothos v4 SchemaBuilder instance.");
  }
  const requiredMethods = [
    "enumType",
    "objectRef",
    "inputType",
    "queryType",
    "queryFields",
    "mutationType",
    "mutationFields",
  ] as const;
  for (const method of requiredMethods) {
    if (typeof builder[method] !== "function") {
      throw new TypeError(
        `Provided Pothos SchemaBuilder is missing required method "${method}".`,
      );
    }
  }
}

function resolvePaymosClient(
  context: unknown,
  options: RegisterPaymosSchemaOptions | undefined,
  secrets: readonly (string | null | undefined)[] | undefined,
): PaymosClient {
  let client: PaymosClient | null | undefined;
  if (options?.getClient) {
    client = options.getClient(context);
  }
  if (client === undefined || client === null) {
    client = options?.client;
  }
  if ((client === undefined || client === null) && isRecordObject(context)) {
    const ctxClient = (context as PaymosGraphQLContext).paymos;
    if (ctxClient instanceof PaymosClient) {
      client = ctxClient;
    }
  }
  if (!(client instanceof PaymosClient)) {
    throw new PaymosGraphQLError(
      buildStaticProblemObject({
        status: 500,
        code: "paymos_client_not_configured",
        title: "Internal Server Error",
        detail: "Paymos client is not configured in GraphQL context.",
        secrets,
      }),
      secrets,
    );
  }
  return client;
}

function buildForbiddenGraphQLError(
  secrets: readonly (string | null | undefined)[] | undefined,
): PaymosGraphQLError {
  return new PaymosGraphQLError(
    buildStaticProblemObject({
      status: 403,
      code: "forbidden",
      title: "Forbidden",
      detail: "Not authorized to perform this Paymos operation.",
      secrets,
    }),
    secrets,
  );
}

async function runPaymosResolver<T>(
  action: PaymosPothosAction,
  context: unknown,
  authorize: PaymosPothosAuthorizeFn,
  options: RegisterPaymosSchemaOptions,
  secrets: readonly (string | null | undefined)[] | undefined,
  fn: (client: PaymosClient) => Promise<T>,
): Promise<T> {
  try {
    const verdict = await authorize(action, context);
    if (verdict !== true && verdict !== undefined) {
      throw buildForbiddenGraphQLError(secrets);
    }
  } catch (authErr) {
    if (
      authErr instanceof PaymosGraphQLError &&
      (authErr.extensions.status === 401 || authErr.extensions.status === 403)
    ) {
      throw toPaymosGraphQLError(authErr, secrets);
    }
    throw buildForbiddenGraphQLError(secrets);
  }

  const client = resolvePaymosClient(context, options, secrets);
  try {
    return await fn(client);
  } catch (err) {
    throw toPaymosGraphQLError(err, secrets);
  }
}

function assertNonEmptyIdArg(
  raw: unknown,
  secrets: readonly (string | null | undefined)[] | undefined,
): string {
  if (typeof raw !== "string" || raw.trim().length === 0) {
    throw new PaymosGraphQLError(
      buildStaticProblemObject({
        status: 400,
        code: "validation_failed",
        title: "Bad Request",
        detail: "Paymos identifier argument must be a non-empty string.",
        secrets,
      }),
      secrets,
    );
  }
  return raw;
}

/**
 * Registers the canonical Paymos GraphQL schema onto any Pothos v4 `SchemaBuilder`:
 * - Enums: `PaymosInvoiceStatus`, `PaymosAssetCode`, `PaymosDepositNetwork`,
 *   `PaymosWithdrawalNetwork`, `PaymosPaymentChannelStatus`, `PaymosRefundMode`,
 *   `PaymosWithdrawalStatus`, `PaymosChannelDepositStatus`
 * - Objects: `PaymosInvoice` (with fail-closed `hostedCheckoutUrl` bound to `invoiceId`),
 *   `PaymosPaymentChannel`, `PaymosChannelDeposit`, `PaymosBalance`, `PaymosWithdrawal`,
 *   `PaymosRefund`, `PaymosServerTime`, `PaymosProblem`, plus list & nested supporting types
 * - Inputs: canonical Create / Confirm / Cancel / Filter input object types
 * - Base queries (6): `paymosServerTime`, `paymosInvoice`, `paymosInvoices`,
 *   `paymosPaymentChannel`, `paymosPaymentChannels`, `paymosPaymentChannelDeposits`
 * - Opt-in payout queries (`enablePayouts: true`, 3): `paymosBalances`, `paymosWithdrawal`,
 *   `paymosWithdrawals`
 * - Opt-in refund queries (`enableRefunds: true`, 2): `paymosRefund`, `paymosRefunds`
 * - Base mutations (4): `createPaymosInvoice`, `confirmPaymosInvoicePayment`,
 *   `cancelPaymosInvoice`, `createPaymosPaymentChannel`
 * - Opt-in payout mutations (`enablePayouts: true`, 2): `createPaymosWithdrawal`,
 *   `cancelPaymosWithdrawal`
 * - Opt-in refund mutation (`enableRefunds: true`, 1): `createPaymosRefund`
 *
 * Security invariants:
 * - Requires an explicit `options.authorize(action, context)` callback (fails closed with
 *   `TypeError` if omitted).
 * - Refund and payout/balance fields are **disabled by default** (`enableRefunds: false`,
 *   `enablePayouts: false`).
 */
export function registerPaymosSchema(
  builder: PothosSchemaBuilderLike,
  options: RegisterPaymosSchemaOptions,
): PaymosRegisteredSchema {
  assertValidPothosBuilder(builder);

  if (!isRecordObject(options) || typeof options.authorize !== "function") {
    throw new TypeError(
      "registerPaymosSchema requires an explicit `authorize(action, context)` function.",
    );
  }

  if (builder.configStore?.hasConfig("PaymosInvoiceStatus")) {
    throw new RangeError(
      "Paymos GraphQL schema has already been registered on this Pothos SchemaBuilder.",
    );
  }

  const authorize = options.authorize;
  const secrets = options.secrets;
  const includeQueries = options.includeQueries !== false;
  const includeMutations = options.includeMutations !== false;
  const enableRefunds = options.enableRefunds === true;
  const enablePayouts = options.enablePayouts === true;
  const ensureRootTypes = options.ensureRootTypes !== false;

  // -------------------------------------------------------------------------
  // 1. Canonical Paymos Enums
  // -------------------------------------------------------------------------

  const PaymosInvoiceStatusRef = builder.enumType("PaymosInvoiceStatus", {
    description:
      "Canonical 9-state Paymos invoice lifecycle statuses mapped to exact lowercase wire strings.",
    values: {
      AWAITING_CLIENT: {
        value: "awaiting_client",
        description: "Invoice created; awaiting payer currency and deposit network selection.",
      },
      AWAITING_PAYMENT: {
        value: "awaiting_payment",
        description: "Deposit address assigned; awaiting on-chain transfer.",
      },
      CONFIRMING: {
        value: "confirming",
        description: "On-chain transfer detected; awaiting required block confirmations.",
      },
      UNDERPAID_WAITING: {
        value: "underpaid_waiting",
        description: "Partial on-chain payment received while the invoice window remains open.",
      },
      PAID: {
        value: "paid",
        description: "Exact invoice amount confirmed (terminal, settled).",
      },
      PAID_OVER: {
        value: "paid_over",
        description: "Overpaid invoice confirmed (terminal, settled).",
      },
      UNDERPAID: {
        value: "underpaid",
        description: "Invoice window closed with insufficient payment (terminal).",
      },
      EXPIRED: {
        value: "expired",
        description: "Invoice expired before payment was received (terminal).",
      },
      CANCELLED: {
        value: "cancelled",
        description: "Invoice cancelled strictly from awaiting_client (terminal).",
      },
    },
  });

  const PaymosAssetCodeRef = builder.enumType("PaymosAssetCode", {
    description:
      "Paymos supported crypto settlement assets: 4 stablecoins (USDT, USDC, USD1, DAI; 2dp) and gold-backed XAUT (ERC20-only; 6dp).",
    values: {
      USDT: { value: "USDT", description: "Tether USD stablecoin (2 decimal places)." },
      USDC: { value: "USDC", description: "USD Coin stablecoin (2 decimal places)." },
      USD1: { value: "USD1", description: "USD1 stablecoin (2 decimal places)." },
      DAI: { value: "DAI", description: "DAI stablecoin (ERC20-only, 2 decimal places)." },
      XAUT: {
        value: "XAUT",
        description: "Tether Gold gold-backed token (ERC20-only, 6 decimal places).",
      },
    },
  });

  const PaymosDepositNetworkRef = builder.enumType("PaymosDepositNetwork", {
    description:
      "All 13 mainnet blockchain networks supported for Paymos invoice deposits (NEAR and SUI are deposit-only).",
    values: {
      TRC20: { value: "TRC20", description: "Tron mainnet (chain_id 728126428)." },
      ERC20: { value: "ERC20", description: "Ethereum mainnet (chain_id 1)." },
      BEP20: { value: "BEP20", description: "BNB Smart Chain mainnet (chain_id 56)." },
      POLYGON: { value: "POLYGON", description: "Polygon PoS mainnet (chain_id 137)." },
      ARBITRUM: { value: "ARBITRUM", description: "Arbitrum One mainnet (chain_id 42161)." },
      OPTIMISM: { value: "OPTIMISM", description: "Optimism mainnet (chain_id 10)." },
      BASE: { value: "BASE", description: "Base mainnet (chain_id 8453)." },
      TON: { value: "TON", description: "TON mainnet (chain_id -239)." },
      AVAX: { value: "AVAX", description: "Avalanche C-Chain mainnet (chain_id 43114)." },
      SOL: { value: "SOL", description: "Solana mainnet (chain_id -2)." },
      NEAR: { value: "NEAR", description: "NEAR mainnet (deposit-only; chain_id -15)." },
      SUI: { value: "SUI", description: "Sui mainnet (deposit-only; chain_id -21)." },
      PLASMA: { value: "PLASMA", description: "Plasma mainnet (chain_id 9745)." },
    },
  });

  const PaymosWithdrawalNetworkRef = builder.enumType("PaymosWithdrawalNetwork", {
    description:
      "All 11 mainnet blockchain networks supported for Paymos withdrawals and Payment Channels (NEAR and SUI excluded).",
    values: {
      TRC20: { value: "TRC20", description: "Tron mainnet (chain_id 728126428)." },
      ERC20: { value: "ERC20", description: "Ethereum mainnet (chain_id 1)." },
      BEP20: { value: "BEP20", description: "BNB Smart Chain mainnet (chain_id 56)." },
      POLYGON: { value: "POLYGON", description: "Polygon PoS mainnet (chain_id 137)." },
      ARBITRUM: { value: "ARBITRUM", description: "Arbitrum One mainnet (chain_id 42161)." },
      OPTIMISM: { value: "OPTIMISM", description: "Optimism mainnet (chain_id 10)." },
      BASE: { value: "BASE", description: "Base mainnet (chain_id 8453)." },
      TON: { value: "TON", description: "TON mainnet (chain_id -239)." },
      AVAX: { value: "AVAX", description: "Avalanche C-Chain mainnet (chain_id 43114)." },
      SOL: { value: "SOL", description: "Solana mainnet (chain_id -2)." },
      PLASMA: { value: "PLASMA", description: "Plasma mainnet (chain_id 9745)." },
    },
  });

  const PaymosPaymentChannelStatusRef = builder.enumType("PaymosPaymentChannelStatus", {
    description: "Canonical Paymos Payment Channel lifecycle statuses.",
    values: {
      ACTIVE: { value: "active", description: "Channel is active and accepting deposits." },
      BLOCKED: { value: "blocked", description: "Channel is blocked from accepting new deposits." },
      PROVISIONING: {
        value: "provisioning",
        description: "Channel deposit addresses are being provisioned across networks.",
      },
    },
  });

  const PaymosRefundModeRef = builder.enumType("PaymosRefundMode", {
    description: "Canonical server-calculated Paymos invoice refund modes.",
    values: {
      FULL: { value: "full", description: "Refund the full settled invoice payment." },
      OVERPAYMENT: {
        value: "overpayment",
        description: "Refund only the overpaid excess amount above the invoice price.",
      },
    },
  });

  const PaymosWithdrawalStatusRef = builder.enumType("PaymosWithdrawalStatus", {
    description: "Canonical Paymos withdrawal and refund execution statuses.",
    values: {
      CREATED: { value: "created", description: "Withdrawal created." },
      PENDING_REVIEW: { value: "pending_review", description: "Withdrawal pending review." },
      SIGNED: { value: "signed", description: "Withdrawal signed for broadcast." },
      CANCELLING: { value: "cancelling", description: "Withdrawal cancellation in progress." },
      COMPLETED: { value: "completed", description: "Withdrawal confirmed on-chain (terminal)." },
      FAILED: { value: "failed", description: "Withdrawal failed (terminal)." },
      CANCELLED: { value: "cancelled", description: "Withdrawal cancelled (terminal)." },
    },
  });

  const PaymosChannelDepositStatusRef = builder.enumType("PaymosChannelDepositStatus", {
    description: "Canonical Paymos Payment Channel deposit statuses.",
    values: {
      CONFIRMING: { value: "confirming", description: "Deposit detected; awaiting confirmations." },
      REORGED: { value: "reorged", description: "Unconfirmed deposit reorganized off-chain." },
      CONFIRMED: { value: "confirmed", description: "Deposit finalized on-chain." },
    },
  });

  // -------------------------------------------------------------------------
  // 2. Canonical Paymos Object Types (string-only monetary fields)
  // -------------------------------------------------------------------------

  const PaymosInvoiceProductRef = builder
    .objectRef<PaymosInvoiceProductItem>("PaymosInvoiceProduct")
    .implement({
      description: "Paymos invoice line item with canonical decimal string unitAmount.",
      fields: (t) => ({
        title: t.string({ nullable: false, resolve: (p) => p.title }),
        description: t.string({ nullable: true, resolve: (p) => p.description ?? null }),
        quantity: t.int({ nullable: false, resolve: (p) => p.quantity }),
        unitAmount: t.string({ nullable: false, resolve: (p) => p.unit_amount }),
      }),
    });

  const PaymosInvoiceOrderRef = builder
    .objectRef<PaymosInvoiceOrderInfo>("PaymosInvoiceOrder")
    .implement({
      description: "Merchant order metadata attached to a Paymos invoice.",
      fields: (t) => ({
        externalId: t.string({ nullable: true, resolve: (o) => o.external_id ?? null }),
        amount: t.string({ nullable: true, resolve: (o) => o.amount ?? null }),
        currency: t.string({ nullable: true, resolve: (o) => o.currency ?? null }),
        network: t.field({
          type: PaymosDepositNetworkRef,
          nullable: true,
          resolve: (o) => o.network ?? null,
        }),
        clientId: t.string({ nullable: true, resolve: (o) => o.client_id ?? null }),
        priceId: t.string({ nullable: true, resolve: (o) => o.price_id ?? null }),
        products: t.field({
          type: [PaymosInvoiceProductRef],
          nullable: true,
          resolve: (o) => (o.products ? [...o.products] : null),
        }),
      }),
    });

  const PaymosInvoiceTransferRef = builder
    .objectRef<PaymosInvoiceTransferInfo>("PaymosInvoiceTransfer")
    .implement({
      description: "On-chain transfer detected for a Paymos invoice.",
      fields: (t) => ({
        txHash: t.string({ nullable: false, resolve: (tr) => tr.tx_hash }),
        amount: t.string({ nullable: false, resolve: (tr) => tr.amount }),
        status: t.string({ nullable: false, resolve: (tr) => tr.status }),
        createdAt: t.float({ nullable: true, resolve: (tr) => tr.created_at ?? null }),
        confirmedAt: t.float({ nullable: true, resolve: (tr) => tr.confirmed_at ?? null }),
        requiredConfirmations: t.int({
          nullable: true,
          resolve: (tr) => tr.required_confirmations ?? null,
        }),
        estimatedConfirmationAt: t.float({
          nullable: true,
          resolve: (tr) => tr.estimated_confirmation_at ?? null,
        }),
        explorerUrl: t.string({
          nullable: true,
          resolve: (tr) => toSafeHttpsUrl(tr.explorer_url),
        }),
      }),
    });

  const PaymosInvoicePaymentRef = builder
    .objectRef<PaymosInvoicePaymentInfo>("PaymosInvoicePayment")
    .implement({
      description:
        "On-chain payment details for a Paymos invoice (all monetary fields are decimal strings).",
      fields: (t) => ({
        network: t.string({ nullable: true, resolve: (p) => p.network ?? null }),
        currency: t.field({
          type: PaymosAssetCodeRef,
          nullable: true,
          resolve: (p) => p.currency ?? null,
        }),
        chainId: t.int({ nullable: true, resolve: (p) => toSafeInt32(p.chain_id) }),
        address: t.string({ nullable: true, resolve: (p) => p.address ?? null }),
        contractAddress: t.string({
          nullable: true,
          resolve: (p) => p.contract_address ?? null,
        }),
        expected: t.string({ nullable: true, resolve: (p) => p.expected ?? null }),
        paid: t.string({ nullable: true, resolve: (p) => p.paid ?? null }),
        remaining: t.string({ nullable: true, resolve: (p) => p.remaining ?? null }),
        fee: t.string({ nullable: true, resolve: (p) => p.fee ?? null }),
        net: t.string({ nullable: true, resolve: (p) => p.net ?? null }),
        exchangeRate: t.string({ nullable: true, resolve: (p) => p.exchange_rate ?? null }),
        received: t.string({ nullable: true, resolve: (p) => p.received ?? null }),
        txHash: t.string({ nullable: true, resolve: (p) => p.tx_hash ?? null }),
        transfers: t.field({
          type: [PaymosInvoiceTransferRef],
          nullable: true,
          resolve: (p) => (p.transfers ? [...p.transfers] : null),
        }),
      }),
    });

  const PaymosInvoiceRef = builder
    .objectRef<PaymosInvoiceState>("PaymosInvoice")
    .implement({
      description:
        "Paymos invoice snapshot with string-only monetary amounts and fail-closed hostedCheckoutUrl allowlist validation bound to invoiceId.",
      fields: (t) => ({
        invoiceId: t.string({ nullable: false, resolve: (inv) => inv.invoice_id }),
        status: t.field({
          type: PaymosInvoiceStatusRef,
          nullable: false,
          resolve: (inv) => inv.status,
        }),
        isFinal: t.boolean({ nullable: false, resolve: (inv) => inv.is_final }),
        isTest: t.boolean({ nullable: false, resolve: (inv) => inv.is_test }),
        hostedCheckoutUrl: t.string({
          nullable: true,
          description:
            "Hosted Checkout URL fail-closed validated against checkout.paymos.io / pay.paymos.io and bound to invoiceId.",
          resolve: (inv) => resolveSafeHostedCheckoutUrl(inv, secrets),
        }),
        paymentUrl: t.string({
          nullable: true,
          description:
            "Short or canonical Paymos payment URL fail-closed validated against allowlist and bound to invoiceId.",
          resolve: (inv) => resolveSafePaymentUrl(inv, secrets),
        }),
        projectId: t.string({ nullable: true, resolve: (inv) => inv.project_id ?? null }),
        externalOrderId: t.string({
          nullable: true,
          resolve: (inv) => inv.external_order_id ?? null,
        }),
        amount: t.string({ nullable: true, resolve: (inv) => inv.amount ?? null }),
        currency: t.string({ nullable: true, resolve: (inv) => inv.currency ?? null }),
        order: t.field({
          type: PaymosInvoiceOrderRef,
          nullable: true,
          resolve: (inv) => inv.order ?? null,
        }),
        payment: t.field({
          type: PaymosInvoicePaymentRef,
          nullable: true,
          resolve: (inv) => inv.payment ?? null,
        }),
        paidLateAt: t.float({ nullable: true, resolve: (inv) => inv.paid_late_at ?? null }),
        createdAt: t.float({ nullable: true, resolve: (inv) => inv.created_at ?? null }),
        updatedAt: t.float({ nullable: true, resolve: (inv) => inv.updated_at ?? null }),
        expiresAt: t.float({ nullable: true, resolve: (inv) => inv.expires_at ?? null }),
        completedAt: t.float({ nullable: true, resolve: (inv) => inv.completed_at ?? null }),
        lastOccurredAt: t.float({
          nullable: true,
          resolve: (inv) => inv.last_occurred_at ?? null,
        }),
        lastEventId: t.string({ nullable: true, resolve: (inv) => inv.last_event_id ?? null }),
      }),
    });

  const PaymosInvoiceListRef = builder
    .objectRef<ListPaymosInvoicesResult>("PaymosInvoiceList")
    .implement({
      description: "Paginated Paymos invoice list.",
      fields: (t) => ({
        items: t.field({
          type: [PaymosInvoiceRef],
          nullable: { list: false, items: false },
          resolve: (res) => [...res.items],
        }),
        nextCursor: t.string({ nullable: true, resolve: (res) => res.next_cursor ?? null }),
      }),
    });

  const PaymosPaymentChannelTokenRef = builder
    .objectRef<PaymosPaymentChannelTokenInfo>("PaymosPaymentChannelToken")
    .implement({
      description: "Token configuration on a Paymos Payment Channel network.",
      fields: (t) => ({
        symbol: t.field({
          type: PaymosAssetCodeRef,
          nullable: false,
          resolve: (tok) => tok.symbol,
        }),
        minimumDeposit: t.string({
          nullable: true,
          resolve: (tok) => tok.minimum_deposit ?? null,
        }),
      }),
    });

  const PaymosPaymentChannelNetworkRef = builder
    .objectRef<PaymosPaymentChannelNetworkInfo>("PaymosPaymentChannelNetwork")
    .implement({
      description:
        "Network allocation on a Paymos Payment Channel (address may be null while provisioning).",
      fields: (t) => ({
        network: t.field({
          type: PaymosWithdrawalNetworkRef,
          nullable: false,
          resolve: (net) => net.network,
        }),
        status: t.string({ nullable: false, resolve: (net) => net.status }),
        address: t.string({ nullable: true, resolve: (net) => net.address ?? null }),
        tokens: t.field({
          type: [PaymosPaymentChannelTokenRef],
          nullable: { list: false, items: false },
          resolve: (net) => [...net.tokens],
        }),
      }),
    });

  const PaymosPaymentChannelRef = builder
    .objectRef<PaymosPaymentChannelRecord>("PaymosPaymentChannel")
    .implement({
      description: "Paymos persistent multi-network Payment Channel.",
      fields: (t) => ({
        id: t.string({ nullable: false, resolve: (ch) => ch.id }),
        projectId: t.string({ nullable: false, resolve: (ch) => ch.project_id }),
        externalId: t.string({ nullable: false, resolve: (ch) => ch.external_id }),
        status: t.field({
          type: PaymosPaymentChannelStatusRef,
          nullable: false,
          resolve: (ch) => ch.status,
        }),
        isAcceptingPayments: t.boolean({
          nullable: false,
          resolve: (ch) => ch.is_accepting_payments,
        }),
        isFullyProvisioned: t.boolean({
          nullable: false,
          resolve: (ch) => ch.is_fully_provisioned,
        }),
        isTest: t.boolean({ nullable: false, resolve: (ch) => ch.is_test }),
        appliedFeePercent: t.float({
          nullable: false,
          resolve: (ch) => ch.applied_fee_percent,
        }),
        customerFeePercent: t.int({
          nullable: false,
          resolve: (ch) => ch.customer_fee_percent,
        }),
        networks: t.field({
          type: [PaymosPaymentChannelNetworkRef],
          nullable: { list: false, items: false },
          resolve: (ch) => [...ch.networks],
        }),
        createdAt: t.float({ nullable: false, resolve: (ch) => ch.created_at }),
        updatedAt: t.float({ nullable: false, resolve: (ch) => ch.updated_at }),
      }),
    });

  const PaymosPaymentChannelListRef = builder
    .objectRef<ListPaymosPaymentChannelsResult>("PaymosPaymentChannelList")
    .implement({
      description: "Paginated Paymos Payment Channel list.",
      fields: (t) => ({
        items: t.field({
          type: [PaymosPaymentChannelRef],
          nullable: { list: false, items: false },
          resolve: (res) => [...res.items],
        }),
        nextCursor: t.string({ nullable: true, resolve: (res) => res.next_cursor }),
      }),
    });

  const PaymosChannelDepositBlockageRef = builder
    .objectRef<PaymosPaymentChannelDepositFeedBlockage>("PaymosChannelDepositBlockage")
    .implement({
      description: "Paired blockage metadata when a Payment Channel deposit feed pauses.",
      fields: (t) => ({
        depositId: t.string({ nullable: false, resolve: (b) => b.deposit_id }),
        reason: t.string({ nullable: false, resolve: (b) => b.reason }),
      }),
    });

  const PaymosChannelDepositRef = builder
    .objectRef<PaymosPaymentChannelDepositRecord>("PaymosChannelDeposit")
    .implement({
      description:
        "Paymos Payment Channel deposit event (all monetary fields are canonical decimal strings).",
      fields: (t) => ({
        id: t.string({ nullable: false, resolve: (d) => d.id }),
        paymentChannelId: t.string({
          nullable: true,
          resolve: (d) => d.payment_channel_id ?? null,
        }),
        projectId: t.string({ nullable: true, resolve: (d) => d.project_id ?? null }),
        paymentChannelExternalId: t.string({
          nullable: true,
          resolve: (d) => d.payment_channel_external_id ?? null,
        }),
        status: t.field({
          type: PaymosChannelDepositStatusRef,
          nullable: false,
          resolve: (d) => d.status,
        }),
        isFinal: t.boolean({ nullable: true, resolve: (d) => d.is_final ?? null }),
        isTest: t.boolean({ nullable: false, resolve: (d) => d.is_test }),
        currency: t.field({
          type: PaymosAssetCodeRef,
          nullable: false,
          resolve: (d) => d.currency,
        }),
        network: t.field({
          type: PaymosWithdrawalNetworkRef,
          nullable: false,
          resolve: (d) => d.network,
        }),
        chainId: t.int({ nullable: true, resolve: (d) => toSafeInt32(d.chain_id) }),
        contractAddress: t.string({
          nullable: true,
          resolve: (d) => d.contract_address ?? null,
        }),
        gross: t.string({ nullable: false, resolve: (d) => d.gross }),
        fee: t.string({ nullable: true, resolve: (d) => d.fee ?? null }),
        net: t.string({ nullable: true, resolve: (d) => d.net ?? null }),
        txHash: t.string({ nullable: true, resolve: (d) => d.tx_hash ?? null }),
        transferId: t.string({ nullable: true, resolve: (d) => d.transfer_id ?? null }),
        sourceAddress: t.string({ nullable: true, resolve: (d) => d.source_address ?? null }),
        destinationAddress: t.string({
          nullable: true,
          resolve: (d) => d.destination_address ?? null,
        }),
        blockHeight: t.float({ nullable: true, resolve: (d) => d.block_height ?? null }),
        explorerUrl: t.string({
          nullable: true,
          resolve: (d) => toSafeHttpsUrl(d.explorer_url),
        }),
        createdAt: t.float({ nullable: true, resolve: (d) => d.created_at ?? null }),
        updatedAt: t.float({ nullable: true, resolve: (d) => d.updated_at ?? null }),
        confirmedAt: t.float({ nullable: true, resolve: (d) => d.confirmed_at ?? null }),
      }),
    });

  const PaymosChannelDepositListRef = builder
    .objectRef<ListPaymosPaymentChannelDepositsResult>("PaymosChannelDepositList")
    .implement({
      description:
        "Cursor-paginated Paymos Payment Channel deposit feed with non-null nextCursor and confirmedFrom binding.",
      fields: (t) => ({
        items: t.field({
          type: [PaymosChannelDepositRef],
          nullable: { list: false, items: false },
          resolve: (res) => [...res.items],
        }),
        nextCursor: t.string({ nullable: false, resolve: (res) => res.next_cursor }),
        confirmedFrom: t.float({ nullable: true, resolve: (res) => res.confirmed_from ?? null }),
        blocked: t.field({
          type: PaymosChannelDepositBlockageRef,
          nullable: true,
          resolve: (res) => res.blocked ?? null,
        }),
      }),
    });

  const PaymosBalanceRef = builder
    .objectRef<PaymosAssetBalance>("PaymosBalance")
    .implement({
      description:
        "Merchant custodial balance per crypto settlement asset (string-only monetary fields; Payout rk_* key required).",
      fields: (t) => ({
        currency: t.field({
          type: PaymosAssetCodeRef,
          nullable: false,
          resolve: (b) => b.currency,
        }),
        available: t.string({ nullable: false, resolve: (b) => b.available }),
        pending: t.string({ nullable: true, resolve: (b) => b.pending ?? null }),
        locked: t.string({ nullable: true, resolve: (b) => b.locked ?? null }),
        total: t.string({ nullable: true, resolve: (b) => b.total ?? null }),
      }),
    });

  const PaymosWithdrawalRef = builder
    .objectRef<PaymosWithdrawalRecord>("PaymosWithdrawal")
    .implement({
      description:
        "Paymos custodial merchant payout withdrawal (Payout rk_* key required; string-only amounts).",
      fields: (t) => ({
        withdrawalId: t.string({ nullable: false, resolve: (w) => w.withdrawal_id }),
        externalOrderId: t.string({ nullable: false, resolve: (w) => w.external_order_id }),
        status: t.field({
          type: PaymosWithdrawalStatusRef,
          nullable: false,
          resolve: (w) => w.status,
        }),
        isFinal: t.boolean({ nullable: false, resolve: (w) => w.is_final }),
        isTest: t.boolean({ nullable: false, resolve: (w) => w.is_test }),
        amount: t.string({ nullable: false, resolve: (w) => w.amount }),
        fee: t.string({ nullable: true, resolve: (w) => w.fee ?? null }),
        currency: t.field({
          type: PaymosAssetCodeRef,
          nullable: false,
          resolve: (w) => w.currency,
        }),
        network: t.field({
          type: PaymosWithdrawalNetworkRef,
          nullable: false,
          resolve: (w) => w.network,
        }),
        destinationAddress: t.string({
          nullable: false,
          resolve: (w) => w.destination_address,
        }),
        txHash: t.string({ nullable: true, resolve: (w) => w.tx_hash ?? null }),
        explorerUrl: t.string({
          nullable: true,
          resolve: (w) => toSafeHttpsUrl(w.explorer_url),
        }),
        createdAt: t.float({ nullable: false, resolve: (w) => w.created_at }),
        completedAt: t.float({ nullable: true, resolve: (w) => w.completed_at ?? null }),
        failedAt: t.float({ nullable: true, resolve: (w) => w.failed_at ?? null }),
        cancelledAt: t.float({ nullable: true, resolve: (w) => w.cancelled_at ?? null }),
      }),
    });

  const PaymosWithdrawalListRef = builder
    .objectRef<ListPaymosWithdrawalsResult>("PaymosWithdrawalList")
    .implement({
      description: "Paginated Paymos withdrawal list.",
      fields: (t) => ({
        items: t.field({
          type: [PaymosWithdrawalRef],
          nullable: { list: false, items: false },
          resolve: (res) => [...res.items],
        }),
        nextCursor: t.string({ nullable: true, resolve: (res) => res.next_cursor }),
      }),
    });

  const PaymosRefundRef = builder
    .objectRef<PaymosRefundRecord>("PaymosRefund")
    .implement({
      description:
        "Server-calculated Paymos invoice refund routed back to the original first_sender.",
      fields: (t) => ({
        withdrawalId: t.string({ nullable: false, resolve: (r) => r.withdrawal_id }),
        invoiceId: t.string({ nullable: false, resolve: (r) => r.invoice_id }),
        mode: t.field({
          type: PaymosRefundModeRef,
          nullable: false,
          resolve: (r) => r.mode,
        }),
        amount: t.string({ nullable: false, resolve: (r) => r.amount }),
        currency: t.field({
          type: PaymosAssetCodeRef,
          nullable: false,
          resolve: (r) => r.currency,
        }),
        network: t.field({
          type: PaymosWithdrawalNetworkRef,
          nullable: false,
          resolve: (r) => r.network,
        }),
        status: t.field({
          type: PaymosWithdrawalStatusRef,
          nullable: false,
          resolve: (r) => r.status,
        }),
        firstSender: t.string({ nullable: false, resolve: (r) => r.first_sender }),
        createdAt: t.float({ nullable: false, resolve: (r) => r.created_at }),
        type: t.string({ nullable: false, resolve: (r) => r.type }),
        projectId: t.string({ nullable: false, resolve: (r) => r.project_id }),
        isTest: t.boolean({ nullable: false, resolve: (r) => r.is_test }),
        externalOrderId: t.string({
          nullable: true,
          resolve: (r) => r.external_order_id ?? null,
        }),
        isFinal: t.boolean({ nullable: true, resolve: (r) => r.is_final ?? null }),
        completedAt: t.float({ nullable: true, resolve: (r) => r.completed_at ?? null }),
        destinationAddress: t.string({
          nullable: true,
          resolve: (r) => r.destination_address ?? null,
        }),
        txHash: t.string({ nullable: true, resolve: (r) => r.tx_hash ?? null }),
        explorerUrl: t.string({
          nullable: true,
          resolve: (r) => toSafeHttpsUrl(r.explorer_url),
        }),
      }),
    });

  const PaymosRefundListRef = builder
    .objectRef<ListPaymosRefundsResult>("PaymosRefundList")
    .implement({
      description: "Paginated Paymos refund list.",
      fields: (t) => ({
        items: t.field({
          type: [PaymosRefundRef],
          nullable: { list: false, items: false },
          resolve: (res) => [...res.items],
        }),
        nextCursor: t.string({ nullable: true, resolve: (res) => res.next_cursor }),
      }),
    });

  const PaymosServerTimeRef = builder
    .objectRef<PaymosSystemTimeResult>("PaymosServerTime")
    .implement({
      description: "Unsigned Paymos API server Unix timestamp from GET /v1/time.",
      fields: (t) => ({
        serverTime: t.float({ nullable: false, resolve: (st) => st.server_time }),
      }),
    });

  const PaymosProblemErrorItemRef = builder
    .objectRef<ProblemErrorItem>("PaymosProblemErrorItem")
    .implement({
      description: "Field-level validation item inside an RFC 9457 PaymosProblem.",
      fields: (t) => ({
        code: t.string({
          nullable: false,
          resolve: (item) =>
            typeof item.code === "string" && /^[a-z0-9_.-]{1,64}$/.test(item.code)
              ? item.code
              : "invalid",
        }),
        field: t.string({
          nullable: true,
          resolve: (item) =>
            typeof item.field === "string" ? redactAndTruncate(item.field, 128, secrets) : null,
        }),
        message: t.string({
          nullable: false,
          resolve: (item) => redactAndTruncate(item.message, 256, secrets) || "Validation error.",
        }),
      }),
    });

  const PaymosProblemRef = builder
    .objectRef<PaymosProblemGraphQLObject>("PaymosProblem")
    .implement({
      description:
        "RFC 9457 Problem Details object with secret-scrubbed fields and static safe fallback details.",
      fields: (t) => ({
        type: t.string({
          nullable: false,
          resolve: (p) => validateProblemTypeUri(p.type, secrets) ?? "about:blank",
        }),
        title: t.string({
          nullable: false,
          resolve: (p) => redactAndTruncate(p.title, 128, secrets) || "Error",
        }),
        status: t.int({
          nullable: false,
          resolve: (p) =>
            Number.isInteger(p.status) && p.status >= 400 && p.status <= 599 ? p.status : 500,
        }),
        detail: t.string({
          nullable: false,
          resolve: (p) =>
            redactAndTruncate(p.detail, MAX_PROBLEM_STRING_LENGTH, secrets) || "Request failed.",
        }),
        code: t.string({
          nullable: false,
          resolve: (p) =>
            typeof p.code === "string" && /^[a-z0-9_.-]{1,64}$/.test(p.code)
              ? p.code
              : "internal_error",
        }),
        category: t.string({
          nullable: true,
          resolve: (p) => p.category ?? getPaymosHttpErrorCategory(p.status) ?? null,
        }),
        field: t.string({
          nullable: true,
          resolve: (p) =>
            typeof p.field === "string" ? redactAndTruncate(p.field, 128, secrets) : null,
        }),
        instance: t.string({
          nullable: true,
          resolve: (p) =>
            typeof p.instance === "string" && p.instance.length > 0
              ? sanitizeForDisplay(p.instance, secrets)
              : null,
        }),
        traceId: t.string({
          nullable: true,
          resolve: (p) =>
            typeof p.traceId === "string" && p.traceId.length > 0
              ? redactAndTruncate(p.traceId, 128, secrets)
              : null,
        }),
        retryAfterSeconds: t.int({
          nullable: true,
          resolve: (p) =>
            typeof p.retryAfterSeconds === "number" &&
            Number.isSafeInteger(p.retryAfterSeconds) &&
            p.retryAfterSeconds >= 0
              ? p.retryAfterSeconds
              : null,
        }),
        errors: t.field({
          type: [PaymosProblemErrorItemRef],
          nullable: true,
          resolve: (p) => (p.errors ? [...p.errors] : null),
        }),
      }),
    });

  // -------------------------------------------------------------------------
  // 3. Canonical Paymos Input Types
  // -------------------------------------------------------------------------

  const PaymosInvoiceProductInputRef = builder.inputType("PaymosInvoiceProductInput", {
    description: "Line item input for createPaymosInvoice (1..50 items; unitAmount decimal string).",
    fields: (t) => ({
      title: t.string({ required: true }),
      description: t.string({ required: false }),
      quantity: t.int({ required: true }),
      unitAmount: t.string({ required: true }),
    }),
  });

  const CreatePaymosInvoiceInputRef = builder.inputType("CreatePaymosInvoiceInput", {
    description:
      "Input for POST /v1/invoices (amount is a canonical decimal string; currency supports 4 stablecoins, gold-backed XAUT, or 45 ISO 4217 fiats).",
    fields: (t) => ({
      projectId: t.string({ required: false }),
      amount: t.string({ required: true }),
      currency: t.string({ required: true }),
      externalOrderId: t.string({ required: true }),
      network: t.field({ type: PaymosDepositNetworkRef, required: false }),
      customerFeePercent: t.int({ required: false }),
      clientId: t.string({ required: false }),
      products: t.field({
        type: [PaymosInvoiceProductInputRef],
        required: { list: false, items: true },
      }),
    }),
  });

  const PaymosInvoicesFilterInputRef = builder.inputType("PaymosInvoicesFilterInput", {
    description: "Closed 7-parameter query filter for GET /v1/invoices.",
    fields: (t) => ({
      projectId: t.string({ required: false }),
      status: t.field({
        type: [PaymosInvoiceStatusRef],
        required: { list: false, items: true },
      }),
      externalOrderId: t.string({ required: false }),
      createdFrom: t.float({ required: false }),
      createdTo: t.float({ required: false }),
      cursor: t.string({ required: false }),
      limit: t.int({ required: false }),
    }),
  });

  const ConfirmPaymosInvoicePaymentInputRef = builder.inputType(
    "ConfirmPaymosInvoicePaymentInput",
    {
      description: "Input for POST /v1/invoices/{id}/confirm-payment.",
      fields: (t) => ({
        invoiceId: t.string({ required: true }),
        currency: t.field({ type: PaymosAssetCodeRef, required: true }),
        network: t.field({ type: PaymosDepositNetworkRef, required: true }),
      }),
    },
  );

  const CancelPaymosInvoiceInputRef = builder.inputType("CancelPaymosInvoiceInput", {
    description: "Input for POST /v1/invoices/{id}/cancel (reason 1..500 UTF-16 code units).",
    fields: (t) => ({
      invoiceId: t.string({ required: true }),
      reason: t.string({ required: true }),
    }),
  });

  const CreatePaymosPaymentChannelInputRef = builder.inputType("CreatePaymosPaymentChannelInput", {
    description: "Input for POST /v1/payment-channels.",
    fields: (t) => ({
      projectId: t.string({ required: false }),
      externalId: t.string({ required: true }),
    }),
  });

  const PaymosPaymentChannelsFilterInputRef = builder.inputType(
    "PaymosPaymentChannelsFilterInput",
    {
      description: "Closed 5-parameter query filter for GET /v1/payment-channels.",
      fields: (t) => ({
        projectId: t.string({ required: false }),
        status: t.field({
          type: [PaymosPaymentChannelStatusRef],
          required: { list: false, items: true },
        }),
        externalId: t.string({ required: false }),
        cursor: t.string({ required: false }),
        limit: t.int({ required: false }),
      }),
    },
  );

  const PaymosChannelDepositsFilterInputRef = builder.inputType(
    "PaymosChannelDepositsFilterInput",
    {
      description:
        "Closed 5-parameter query filter for GET /v1/payment-channel-deposits (confirmedFrom is preserved across paginated cursors).",
      fields: (t) => ({
        projectId: t.string({ required: false }),
        paymentChannelId: t.string({ required: false }),
        confirmedFrom: t.float({ required: false }),
        cursor: t.string({ required: false }),
        limit: t.int({ required: false }),
      }),
    },
  );

  const CreatePaymosWithdrawalInputRef = builder.inputType("CreatePaymosWithdrawalInput", {
    description:
      "Input for POST /v1/withdrawals (Payout rk_* key required; strictly 5 wire fields without project_id).",
    fields: (t) => ({
      destinationAddress: t.string({ required: true }),
      network: t.field({ type: PaymosWithdrawalNetworkRef, required: true }),
      currency: t.field({ type: PaymosAssetCodeRef, required: true }),
      amount: t.string({ required: true }),
      externalOrderId: t.string({ required: true }),
    }),
  });

  const PaymosWithdrawalsFilterInputRef = builder.inputType("PaymosWithdrawalsFilterInput", {
    description: "Closed 6-parameter query filter for GET /v1/withdrawals (Payout rk_* key required).",
    fields: (t) => ({
      status: t.field({
        type: [PaymosWithdrawalStatusRef],
        required: { list: false, items: true },
      }),
      externalOrderId: t.string({ required: false }),
      createdFrom: t.float({ required: false }),
      createdTo: t.float({ required: false }),
      cursor: t.string({ required: false }),
      limit: t.int({ required: false }),
    }),
  });

  const CancelPaymosWithdrawalInputRef = builder.inputType("CancelPaymosWithdrawalInput", {
    description: "Input for POST /v1/withdrawals/{id}/cancel (Payout rk_* key required).",
    fields: (t) => ({
      withdrawalId: t.string({ required: true }),
      reason: t.string({ required: true }),
    }),
  });

  const CreatePaymosRefundInputRef = builder.inputType("CreatePaymosRefundInput", {
    description: "Input for POST /v1/refunds (amount and routing are server-calculated).",
    fields: (t) => ({
      invoiceId: t.string({ required: true }),
      mode: t.field({ type: PaymosRefundModeRef, required: true }),
      externalOrderId: t.string({ required: true }),
    }),
  });

  const PaymosRefundsFilterInputRef = builder.inputType("PaymosRefundsFilterInput", {
    description:
      "Closed 6-parameter query filter for GET /v1/refunds (createdFrom / createdTo are RFC 3339 strings).",
    fields: (t) => ({
      invoiceId: t.string({ required: false }),
      status: t.field({
        type: [PaymosWithdrawalStatusRef],
        required: { list: false, items: true },
      }),
      createdFrom: t.string({ required: false }),
      createdTo: t.string({ required: false }),
      cursor: t.string({ required: false }),
      limit: t.int({ required: false }),
    }),
  });

  // -------------------------------------------------------------------------
  // 4. Root Queries (6 base + 3 opt-in payout + 2 opt-in refund)
  //    & Mutations (4 base + 2 opt-in payout + 1 opt-in refund)
  // -------------------------------------------------------------------------

  const registeredQueries: string[] = [];
  const registeredMutations: string[] = [];

  if (includeQueries) {
    if (ensureRootTypes && !builder.configStore?.hasConfig("Query")) {
      builder.queryType({});
    }

    builder.queryFields((t) => {
      const fields: Record<string, unknown> = {
        paymosServerTime: t.field({
          type: PaymosServerTimeRef,
          nullable: false,
          description: "Fetch unsigned Paymos API server Unix timestamp from GET /v1/time.",
          resolve: (_parent, _args, ctx) =>
            runPaymosResolver(
              { fieldName: "paymosServerTime", operation: "query", scope: "payment" },
              ctx,
              authorize,
              options,
              secrets,
              (client) => client.getTime(),
            ),
        }),
      };

      if (enablePayouts) {
        fields.paymosBalances = t.field({
          type: [PaymosBalanceRef],
          nullable: { list: false, items: false },
          description:
            "Fetch merchant custodial balances from GET /v1/balances (requires Payout rk_* key).",
          resolve: (_parent, _args, ctx) =>
            runPaymosResolver(
              { fieldName: "paymosBalances", operation: "query", scope: "payout" },
              ctx,
              authorize,
              options,
              secrets,
              (client) => client.getBalances(),
            ),
        });
      }

      fields.paymosInvoice = t.field({
        type: PaymosInvoiceRef,
        nullable: false,
        description: "Fetch a single Paymos invoice by invoiceId (GET /v1/invoices/{id}).",
        args: {
          invoiceId: t.arg.string({ required: true }),
        },
        resolve: (_parent, args, ctx) =>
          runPaymosResolver(
            { fieldName: "paymosInvoice", operation: "query", scope: "payment" },
            ctx,
            authorize,
            options,
            secrets,
            (client) => {
              const invoiceId = assertNonEmptyIdArg(args.invoiceId, secrets);
              return client.getInvoice(invoiceId);
            },
          ),
      });

      fields.paymosInvoices = t.field({
        type: PaymosInvoiceListRef,
        nullable: false,
        description: "List Paymos invoices with closed query filters (GET /v1/invoices).",
        args: {
          filter: t.arg({ type: PaymosInvoicesFilterInputRef, required: false }),
        },
        resolve: (_parent, args, ctx) =>
          runPaymosResolver(
            { fieldName: "paymosInvoices", operation: "query", scope: "payment" },
            ctx,
            authorize,
            options,
            secrets,
            (client) => {
              const rawFilter = isRecordObject(args.filter) ? args.filter : undefined;
              const query: ListPaymosInvoicesQuery | undefined = rawFilter
                ? {
                    ...(typeof rawFilter.projectId === "string"
                      ? { project_id: rawFilter.projectId }
                      : {}),
                    ...(Array.isArray(rawFilter.status)
                      ? { status: rawFilter.status as readonly PaymosInvoiceStatus[] }
                      : {}),
                    ...(typeof rawFilter.externalOrderId === "string"
                      ? { external_order_id: rawFilter.externalOrderId }
                      : {}),
                    ...(typeof rawFilter.createdFrom === "number"
                      ? { created_from: rawFilter.createdFrom }
                      : {}),
                    ...(typeof rawFilter.createdTo === "number"
                      ? { created_to: rawFilter.createdTo }
                      : {}),
                    ...(typeof rawFilter.cursor === "string" ? { cursor: rawFilter.cursor } : {}),
                    ...(typeof rawFilter.limit === "number" ? { limit: rawFilter.limit } : {}),
                  }
                : undefined;
              return client.listInvoices(query);
            },
          ),
      });

      fields.paymosPaymentChannel = t.field({
        type: PaymosPaymentChannelRef,
        nullable: false,
        description:
          "Fetch a single Paymos Payment Channel by channelId (GET /v1/payment-channels/{id}).",
        args: {
          channelId: t.arg.string({ required: true }),
        },
        resolve: (_parent, args, ctx) =>
          runPaymosResolver(
            { fieldName: "paymosPaymentChannel", operation: "query", scope: "payment" },
            ctx,
            authorize,
            options,
            secrets,
            (client) => {
              const channelId = assertNonEmptyIdArg(args.channelId, secrets);
              return client.getPaymentChannel(channelId);
            },
          ),
      });

      fields.paymosPaymentChannels = t.field({
        type: PaymosPaymentChannelListRef,
        nullable: false,
        description: "List Paymos Payment Channels (GET /v1/payment-channels).",
        args: {
          filter: t.arg({ type: PaymosPaymentChannelsFilterInputRef, required: false }),
        },
        resolve: (_parent, args, ctx) =>
          runPaymosResolver(
            { fieldName: "paymosPaymentChannels", operation: "query", scope: "payment" },
            ctx,
            authorize,
            options,
            secrets,
            (client) => {
              const rawFilter = isRecordObject(args.filter) ? args.filter : undefined;
              const query: ListPaymosPaymentChannelsQuery | undefined = rawFilter
                ? {
                    ...(typeof rawFilter.projectId === "string"
                      ? { project_id: rawFilter.projectId }
                      : {}),
                    ...(Array.isArray(rawFilter.status)
                      ? { status: rawFilter.status as readonly PaymosPaymentChannelStatus[] }
                      : {}),
                    ...(typeof rawFilter.externalId === "string"
                      ? { external_id: rawFilter.externalId }
                      : {}),
                    ...(typeof rawFilter.cursor === "string" ? { cursor: rawFilter.cursor } : {}),
                    ...(typeof rawFilter.limit === "number" ? { limit: rawFilter.limit } : {}),
                  }
                : undefined;
              return client.listPaymentChannels(query);
            },
          ),
      });

      fields.paymosPaymentChannelDeposits = t.field({
        type: PaymosChannelDepositListRef,
        nullable: false,
        description:
          "Fetch cursor-paginated Payment Channel deposit feed (GET /v1/payment-channel-deposits).",
        args: {
          filter: t.arg({ type: PaymosChannelDepositsFilterInputRef, required: false }),
        },
        resolve: (_parent, args, ctx) =>
          runPaymosResolver(
            { fieldName: "paymosPaymentChannelDeposits", operation: "query", scope: "payment" },
            ctx,
            authorize,
            options,
            secrets,
            (client) => {
              const rawFilter = isRecordObject(args.filter) ? args.filter : undefined;
              const query: ListPaymosPaymentChannelDepositsQuery = rawFilter
                ? {
                    ...(typeof rawFilter.projectId === "string"
                      ? { project_id: rawFilter.projectId }
                      : {}),
                    ...(typeof rawFilter.paymentChannelId === "string"
                      ? { payment_channel_id: rawFilter.paymentChannelId }
                      : {}),
                    ...(typeof rawFilter.confirmedFrom === "number"
                      ? { confirmed_from: rawFilter.confirmedFrom }
                      : {}),
                    ...(typeof rawFilter.cursor === "string" ? { cursor: rawFilter.cursor } : {}),
                    ...(typeof rawFilter.limit === "number" ? { limit: rawFilter.limit } : {}),
                  }
                : {};
              return client.listPaymentChannelDeposits(query);
            },
          ),
      });

      if (enablePayouts) {
        fields.paymosWithdrawal = t.field({
          type: PaymosWithdrawalRef,
          nullable: false,
          description:
            "Fetch a single Paymos withdrawal by withdrawalId (GET /v1/withdrawals/{id}; requires Payout rk_* key).",
          args: {
            withdrawalId: t.arg.string({ required: true }),
          },
          resolve: (_parent, args, ctx) =>
            runPaymosResolver(
              { fieldName: "paymosWithdrawal", operation: "query", scope: "payout" },
              ctx,
              authorize,
              options,
              secrets,
              (client) => {
                const withdrawalId = assertNonEmptyIdArg(args.withdrawalId, secrets);
                return client.getWithdrawal(withdrawalId);
              },
            ),
        });

        fields.paymosWithdrawals = t.field({
          type: PaymosWithdrawalListRef,
          nullable: false,
          description:
            "List Paymos withdrawals (GET /v1/withdrawals; requires Payout rk_* key).",
          args: {
            filter: t.arg({ type: PaymosWithdrawalsFilterInputRef, required: false }),
          },
          resolve: (_parent, args, ctx) =>
            runPaymosResolver(
              { fieldName: "paymosWithdrawals", operation: "query", scope: "payout" },
              ctx,
              authorize,
              options,
              secrets,
              (client) => {
                const rawFilter = isRecordObject(args.filter) ? args.filter : undefined;
                const query: ListPaymosWithdrawalsQuery | undefined = rawFilter
                  ? {
                      ...(Array.isArray(rawFilter.status)
                        ? { status: rawFilter.status as readonly PaymosWithdrawalStatus[] }
                        : {}),
                      ...(typeof rawFilter.externalOrderId === "string"
                        ? { external_order_id: rawFilter.externalOrderId }
                        : {}),
                      ...(typeof rawFilter.createdFrom === "number"
                        ? { created_from: rawFilter.createdFrom }
                        : {}),
                      ...(typeof rawFilter.createdTo === "number"
                        ? { created_to: rawFilter.createdTo }
                        : {}),
                      ...(typeof rawFilter.cursor === "string" ? { cursor: rawFilter.cursor } : {}),
                      ...(typeof rawFilter.limit === "number" ? { limit: rawFilter.limit } : {}),
                    }
                  : undefined;
                return client.listWithdrawals(query);
              },
            ),
        });
      }

      if (enableRefunds) {
        fields.paymosRefund = t.field({
          type: PaymosRefundRef,
          nullable: false,
          description: "Fetch a single Paymos refund by refundId (GET /v1/refunds/{id}).",
          args: {
            refundId: t.arg.string({ required: true }),
          },
          resolve: (_parent, args, ctx) =>
            runPaymosResolver(
              { fieldName: "paymosRefund", operation: "query", scope: "refund" },
              ctx,
              authorize,
              options,
              secrets,
              (client) => {
                const refundId = assertNonEmptyIdArg(args.refundId, secrets);
                return client.getRefund(refundId);
              },
            ),
        });

        fields.paymosRefunds = t.field({
          type: PaymosRefundListRef,
          nullable: false,
          description: "List Paymos refunds with RFC 3339 date filters (GET /v1/refunds).",
          args: {
            filter: t.arg({ type: PaymosRefundsFilterInputRef, required: false }),
          },
          resolve: (_parent, args, ctx) =>
            runPaymosResolver(
              { fieldName: "paymosRefunds", operation: "query", scope: "refund" },
              ctx,
              authorize,
              options,
              secrets,
              (client) => {
                const rawFilter = isRecordObject(args.filter) ? args.filter : undefined;
                const query: ListPaymosRefundsQuery | undefined = rawFilter
                  ? {
                      ...(typeof rawFilter.invoiceId === "string"
                        ? { invoice_id: rawFilter.invoiceId }
                        : {}),
                      ...(Array.isArray(rawFilter.status)
                        ? { status: rawFilter.status as readonly PaymosWithdrawalStatus[] }
                        : {}),
                      ...(typeof rawFilter.createdFrom === "string"
                        ? { created_from: rawFilter.createdFrom }
                        : {}),
                      ...(typeof rawFilter.createdTo === "string"
                        ? { created_to: rawFilter.createdTo }
                        : {}),
                      ...(typeof rawFilter.cursor === "string" ? { cursor: rawFilter.cursor } : {}),
                      ...(typeof rawFilter.limit === "number" ? { limit: rawFilter.limit } : {}),
                    }
                  : undefined;
                return client.listRefunds(query);
              },
            ),
        });
      }

      return fields;
    });

    registeredQueries.push("paymosServerTime");
    if (enablePayouts) {
      registeredQueries.push("paymosBalances");
    }
    registeredQueries.push(
      "paymosInvoice",
      "paymosInvoices",
      "paymosPaymentChannel",
      "paymosPaymentChannels",
      "paymosPaymentChannelDeposits",
    );
    if (enablePayouts) {
      registeredQueries.push("paymosWithdrawal", "paymosWithdrawals");
    }
    if (enableRefunds) {
      registeredQueries.push("paymosRefund", "paymosRefunds");
    }
  }

  if (includeMutations) {
    if (ensureRootTypes && !builder.configStore?.hasConfig("Mutation")) {
      builder.mutationType({});
    }

    builder.mutationFields((t) => {
      const fields: Record<string, unknown> = {
        createPaymosInvoice: t.field({
          type: PaymosInvoiceRef,
          nullable: false,
          description: "Create a Paymos invoice via POST /v1/invoices (Payment pk_* key required).",
          args: {
            input: t.arg({ type: CreatePaymosInvoiceInputRef, required: true }),
          },
          resolve: (_parent, args, ctx) =>
            runPaymosResolver(
              { fieldName: "createPaymosInvoice", operation: "mutation", scope: "payment" },
              ctx,
              authorize,
              options,
              secrets,
              (client) => {
                const raw = isRecordObject(args.input) ? args.input : {};
                const rawProducts = Array.isArray(raw.products)
                  ? raw.products.map((item) => {
                      const rec = isRecordObject(item) ? item : {};
                      return {
                        title: rec.title as string,
                        ...(typeof rec.description === "string"
                          ? { description: rec.description }
                          : {}),
                        quantity: rec.quantity as number,
                        unit_amount: rec.unitAmount as string,
                      };
                    })
                  : undefined;

                const payload: CreatePaymosInvoiceInput = {
                  ...(typeof raw.projectId === "string" ? { project_id: raw.projectId } : {}),
                  amount: raw.amount as string,
                  currency: raw.currency as PaymosCurrency,
                  external_order_id: raw.externalOrderId as string,
                  ...(typeof raw.network === "string"
                    ? { network: raw.network as PaymosDepositNetwork }
                    : {}),
                  ...(typeof raw.customerFeePercent === "number"
                    ? { customer_fee_percent: raw.customerFeePercent }
                    : {}),
                  ...(typeof raw.clientId === "string" ? { client_id: raw.clientId } : {}),
                  ...(rawProducts !== undefined ? { products: rawProducts } : {}),
                };

                return client.createInvoice(payload);
              },
            ),
        }),

        confirmPaymosInvoicePayment: t.field({
          type: PaymosInvoiceRef,
          nullable: false,
          description:
            "Select crypto settlement asset and deposit network for a Paymos invoice (POST /v1/invoices/{id}/confirm-payment).",
          args: {
            input: t.arg({ type: ConfirmPaymosInvoicePaymentInputRef, required: true }),
          },
          resolve: (_parent, args, ctx) =>
            runPaymosResolver(
              {
                fieldName: "confirmPaymosInvoicePayment",
                operation: "mutation",
                scope: "payment",
              },
              ctx,
              authorize,
              options,
              secrets,
              (client) => {
                const raw = isRecordObject(args.input) ? args.input : {};
                const invoiceId = assertNonEmptyIdArg(raw.invoiceId, secrets);
                return client.confirmInvoicePayment(invoiceId, {
                  currency: raw.currency as PaymosCryptoAsset,
                  network: raw.network as PaymosDepositNetwork,
                });
              },
            ),
        }),

        cancelPaymosInvoice: t.field({
          type: PaymosInvoiceRef,
          nullable: false,
          description:
            "Cancel a Paymos invoice strictly while in awaiting_client (POST /v1/invoices/{id}/cancel).",
          args: {
            input: t.arg({ type: CancelPaymosInvoiceInputRef, required: true }),
          },
          resolve: (_parent, args, ctx) =>
            runPaymosResolver(
              { fieldName: "cancelPaymosInvoice", operation: "mutation", scope: "payment" },
              ctx,
              authorize,
              options,
              secrets,
              (client) => {
                const raw = isRecordObject(args.input) ? args.input : {};
                const invoiceId = assertNonEmptyIdArg(raw.invoiceId, secrets);
                return client.cancelInvoice(invoiceId, raw.reason as string);
              },
            ),
        }),

        createPaymosPaymentChannel: t.field({
          type: PaymosPaymentChannelRef,
          nullable: false,
          description:
            "Create a persistent Paymos Payment Channel via POST /v1/payment-channels (Payment pk_* key required).",
          args: {
            input: t.arg({ type: CreatePaymosPaymentChannelInputRef, required: true }),
          },
          resolve: (_parent, args, ctx) =>
            runPaymosResolver(
              { fieldName: "createPaymosPaymentChannel", operation: "mutation", scope: "payment" },
              ctx,
              authorize,
              options,
              secrets,
              (client) => {
                const raw = isRecordObject(args.input) ? args.input : {};
                const payload: CreatePaymosPaymentChannelInput = {
                  ...(typeof raw.projectId === "string" ? { project_id: raw.projectId } : {}),
                  external_id: raw.externalId as string,
                };
                return client.createPaymentChannel(payload);
              },
            ),
        }),
      };

      if (enablePayouts) {
        fields.createPaymosWithdrawal = t.field({
          type: PaymosWithdrawalRef,
          nullable: false,
          description:
            "Create a Paymos withdrawal via POST /v1/withdrawals (Payout rk_* key required).",
          args: {
            input: t.arg({ type: CreatePaymosWithdrawalInputRef, required: true }),
          },
          resolve: (_parent, args, ctx) =>
            runPaymosResolver(
              { fieldName: "createPaymosWithdrawal", operation: "mutation", scope: "payout" },
              ctx,
              authorize,
              options,
              secrets,
              (client) => {
                const raw = isRecordObject(args.input) ? args.input : {};
                const payload: CreatePaymosWithdrawalInput = {
                  destination_address: raw.destinationAddress as string,
                  network: raw.network as PaymosWithdrawalNetwork,
                  currency: raw.currency as PaymosCryptoAsset,
                  amount: raw.amount as string,
                  external_order_id: raw.externalOrderId as string,
                };
                return client.createWithdrawal(payload);
              },
            ),
        });

        fields.cancelPaymosWithdrawal = t.field({
          type: PaymosWithdrawalRef,
          nullable: false,
          description:
            "Cancel an unbroadcast Paymos withdrawal via POST /v1/withdrawals/{id}/cancel (Payout rk_* key required).",
          args: {
            input: t.arg({ type: CancelPaymosWithdrawalInputRef, required: true }),
          },
          resolve: (_parent, args, ctx) =>
            runPaymosResolver(
              { fieldName: "cancelPaymosWithdrawal", operation: "mutation", scope: "payout" },
              ctx,
              authorize,
              options,
              secrets,
              (client) => {
                const raw = isRecordObject(args.input) ? args.input : {};
                const withdrawalId = assertNonEmptyIdArg(raw.withdrawalId, secrets);
                return client.cancelWithdrawal(withdrawalId, raw.reason as string);
              },
            ),
        });
      }

      if (enableRefunds) {
        fields.createPaymosRefund = t.field({
          type: PaymosRefundRef,
          nullable: false,
          description:
            "Create a server-calculated Paymos invoice refund via POST /v1/refunds (Payment pk_* key required).",
          args: {
            input: t.arg({ type: CreatePaymosRefundInputRef, required: true }),
          },
          resolve: (_parent, args, ctx) =>
            runPaymosResolver(
              { fieldName: "createPaymosRefund", operation: "mutation", scope: "refund" },
              ctx,
              authorize,
              options,
              secrets,
              (client) => {
                const raw = isRecordObject(args.input) ? args.input : {};
                const payload: CreatePaymosRefundInput = {
                  invoice_id: raw.invoiceId as string,
                  mode: raw.mode as PaymosRefundMode,
                  external_order_id: raw.externalOrderId as string,
                };
                return client.createRefund(payload);
              },
            ),
        });
      }

      return fields;
    });

    registeredMutations.push(
      "createPaymosInvoice",
      "confirmPaymosInvoicePayment",
      "cancelPaymosInvoice",
      "createPaymosPaymentChannel",
    );
    if (enablePayouts) {
      registeredMutations.push("createPaymosWithdrawal", "cancelPaymosWithdrawal");
    }
    if (enableRefunds) {
      registeredMutations.push("createPaymosRefund");
    }
  }

  return Object.freeze({
    enums: Object.freeze({
      PaymosInvoiceStatus: PaymosInvoiceStatusRef,
      PaymosAssetCode: PaymosAssetCodeRef,
      PaymosDepositNetwork: PaymosDepositNetworkRef,
      PaymosWithdrawalNetwork: PaymosWithdrawalNetworkRef,
      PaymosPaymentChannelStatus: PaymosPaymentChannelStatusRef,
      PaymosRefundMode: PaymosRefundModeRef,
      PaymosWithdrawalStatus: PaymosWithdrawalStatusRef,
      PaymosChannelDepositStatus: PaymosChannelDepositStatusRef,
    }),
    objects: Object.freeze({
      PaymosInvoiceProduct: PaymosInvoiceProductRef,
      PaymosInvoiceOrder: PaymosInvoiceOrderRef,
      PaymosInvoiceTransfer: PaymosInvoiceTransferRef,
      PaymosInvoicePayment: PaymosInvoicePaymentRef,
      PaymosInvoice: PaymosInvoiceRef,
      PaymosInvoiceList: PaymosInvoiceListRef,
      PaymosPaymentChannelToken: PaymosPaymentChannelTokenRef,
      PaymosPaymentChannelNetwork: PaymosPaymentChannelNetworkRef,
      PaymosPaymentChannel: PaymosPaymentChannelRef,
      PaymosPaymentChannelList: PaymosPaymentChannelListRef,
      PaymosChannelDepositBlockage: PaymosChannelDepositBlockageRef,
      PaymosChannelDeposit: PaymosChannelDepositRef,
      PaymosChannelDepositList: PaymosChannelDepositListRef,
      PaymosBalance: PaymosBalanceRef,
      PaymosWithdrawal: PaymosWithdrawalRef,
      PaymosWithdrawalList: PaymosWithdrawalListRef,
      PaymosRefund: PaymosRefundRef,
      PaymosRefundList: PaymosRefundListRef,
      PaymosServerTime: PaymosServerTimeRef,
      PaymosProblemErrorItem: PaymosProblemErrorItemRef,
      PaymosProblem: PaymosProblemRef,
    }),
    inputs: Object.freeze({
      PaymosInvoiceProductInput: PaymosInvoiceProductInputRef,
      CreatePaymosInvoiceInput: CreatePaymosInvoiceInputRef,
      PaymosInvoicesFilterInput: PaymosInvoicesFilterInputRef,
      ConfirmPaymosInvoicePaymentInput: ConfirmPaymosInvoicePaymentInputRef,
      CancelPaymosInvoiceInput: CancelPaymosInvoiceInputRef,
      CreatePaymosPaymentChannelInput: CreatePaymosPaymentChannelInputRef,
      PaymosPaymentChannelsFilterInput: PaymosPaymentChannelsFilterInputRef,
      PaymosChannelDepositsFilterInput: PaymosChannelDepositsFilterInputRef,
      CreatePaymosWithdrawalInput: CreatePaymosWithdrawalInputRef,
      PaymosWithdrawalsFilterInput: PaymosWithdrawalsFilterInputRef,
      CancelPaymosWithdrawalInput: CancelPaymosWithdrawalInputRef,
      CreatePaymosRefundInput: CreatePaymosRefundInputRef,
      PaymosRefundsFilterInput: PaymosRefundsFilterInputRef,
    }),
    queries: Object.freeze(registeredQueries),
    mutations: Object.freeze(registeredMutations),
  });
}

/** Structural Pothos v4 `BuildCache` subset passed into plugin constructors. */
export interface PothosBuildCacheLike {
  readonly builder: PothosSchemaBuilderLike;
  readonly options?: object | undefined;
}

type ResolverLike = (
  parent: unknown,
  args: Record<string, unknown>,
  context: unknown,
  info: unknown,
) => unknown;

function isThenable(value: unknown): value is PromiseLike<unknown> {
  return (
    value !== null &&
    (typeof value === "object" || typeof value === "function") &&
    typeof (value as { readonly then?: unknown }).then === "function"
  );
}

/**
 * Zero-dependency Pothos GraphQL v4 structural plugin (`BasePlugin`-compatible).
 *
 * Register with `registerPaymosPlugin(SchemaBuilder)` and enable on any builder via
 * `new SchemaBuilder({ plugins: [PAYMOS_POTHOS_PLUGIN_NAME], paymos: { ... } })`.
 * Automatically scrubs credentials from resolver errors (default `true`), optionally
 * auto-registers the canonical Paymos schema during `beforeBuild()`, and optionally
 * scrubs resolved string outputs.
 */
export class PaymosPothosPlugin {
  readonly name: string;
  readonly builder: PothosSchemaBuilderLike;
  readonly buildCache: PothosBuildCacheLike;
  readonly options: object;
  readonly #pluginOptions: PaymosPothosPluginOptions;

  constructor(buildCache: PothosBuildCacheLike, name: string = PAYMOS_POTHOS_PLUGIN_NAME) {
    this.name = name;
    this.buildCache = buildCache;
    this.builder = buildCache.builder;
    this.options = buildCache.options ?? {};
    const builderOpts = isRecordObject(buildCache.builder?.options)
      ? buildCache.builder.options
      : undefined;
    const rawOpts = builderOpts?.paymos;
    this.#pluginOptions = isRecordObject(rawOpts) ? (rawOpts as PaymosPothosPluginOptions) : {};
  }

  onTypeConfig<T>(typeConfig: T): T {
    return typeConfig;
  }

  onOutputFieldConfig<T>(fieldConfig: T): T {
    return fieldConfig;
  }

  onInputFieldConfig<T>(fieldConfig: T): T {
    return fieldConfig;
  }

  onEnumValueConfig<T>(valueConfig: T): T {
    return valueConfig;
  }

  beforeBuild(): void {
    if (
      this.#pluginOptions.autoRegisterSchema === true &&
      !this.builder.configStore?.hasConfig("PaymosInvoiceStatus")
    ) {
      if (typeof this.#pluginOptions.authorize !== "function") {
        throw new TypeError(
          "registerPaymosSchema requires an explicit `authorize(action, context)` function.",
        );
      }
      registerPaymosSchema(this.builder, {
        ...this.#pluginOptions,
        authorize: this.#pluginOptions.authorize,
      });
    }
  }

  afterBuild<TSchema>(schema: TSchema): TSchema {
    return schema;
  }

  wrapResolve(resolver: ResolverLike, _fieldConfig: unknown): ResolverLike {
    const scrubErrors = this.#pluginOptions.scrubErrors !== false;
    const scrubStringOutputs = this.#pluginOptions.scrubStringOutputs === true;
    const secrets = this.#pluginOptions.secrets;

    if (!scrubErrors && !scrubStringOutputs) {
      return resolver;
    }

    return (parent, args, context, info) => {
      try {
        const result = resolver(parent, args, context, info);
        if (isThenable(result)) {
          return Promise.resolve(result).then(
            (resolved) =>
              scrubStringOutputs && typeof resolved === "string"
                ? redactSecrets(resolved, secrets)
                : resolved,
            (err: unknown) => {
              if (!scrubErrors) throw err;
              throw toPaymosGraphQLError(err, secrets);
            },
          );
        }
        return scrubStringOutputs && typeof result === "string"
          ? redactSecrets(result, secrets)
          : result;
      } catch (err) {
        if (!scrubErrors) throw err;
        throw toPaymosGraphQLError(err, secrets);
      }
    };
  }

  wrapSubscribe<T>(subscribe: T, _fieldConfig: unknown): T {
    return subscribe;
  }

  wrapArgMappers<T>(resolver: T, _fieldConfig: unknown): T {
    return resolver;
  }

  wrapResolveType<T>(resolveType: T, _typeConfig: unknown): T {
    return resolveType;
  }

  wrapIsTypeOf<T>(isTypeOf: T, _typeConfig: unknown): T {
    return isTypeOf;
  }
}

/**
 * Registers {@link PaymosPothosPlugin} on a Pothos v4 `SchemaBuilder` class without
 * requiring a hard dependency on `@pothos/core`.
 */
export function registerPaymosPlugin(
  SchemaBuilderCtor: PothosSchemaBuilderConstructorLike,
  pluginName: string = PAYMOS_POTHOS_PLUGIN_NAME,
): string {
  if (
    SchemaBuilderCtor === null ||
    (typeof SchemaBuilderCtor !== "function" && typeof SchemaBuilderCtor !== "object") ||
    typeof SchemaBuilderCtor.registerPlugin !== "function"
  ) {
    throw new TypeError(
      "registerPaymosPlugin requires a Pothos v4 SchemaBuilder class with registerPlugin().",
    );
  }
  SchemaBuilderCtor.registerPlugin(pluginName, PaymosPothosPlugin);
  return pluginName;
}
