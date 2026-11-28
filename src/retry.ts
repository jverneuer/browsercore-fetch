/**
 * Pure resend classification for @browsercore/fetch.
 *
 * A request whose REUSED connection died before any response headers may be
 * transparently resent on a fresh connection. The decision lives here as a
 * total, side-effect-free function of (outcome, budgets used, opt-in);
 * client.ts only loops on the returned {@link ResendDecision}. Everything the
 * decision needs is an input — no clock, no I/O, no mutation — so the whole
 * rule set is unit-testable as a decision table.
 *
 * Source of truth — Chromium 140.0.7339.100,
 * net/http/http_network_transaction.cc:
 *
 *   ShouldResendRequest():
 *     bool connection_is_proven = stream_->IsConnectionReused();
 *     bool has_received_headers = GetResponseHeaders() != nullptr;
 *     // NOTE: we resend a request only if we reused a keep-alive connection.
 *     // This automatically prevents an infinite resend loop because we'll run
 *     // out of the cached keep-alive connections eventually.
 *     return connection_is_proven && !has_received_headers;
 *
 *   GetRetryReasonForIOError() maps ERR_CONNECTION_RESET, ERR_CONNECTION_CLOSED,
 *   ERR_CONNECTION_ABORTED, ERR_SOCKET_NOT_CONNECTED and ERR_EMPTY_RESPONSE to
 *   the connection-error reason, and ERR_HTTP2_PING_FAILED /
 *   ERR_HTTP2_SERVER_REFUSED_STREAM to the HTTP/2 reason; HandleIOError() then
 *   resends the first class under ShouldResendRequest() and the second under
 *   HasExceededMaxRetries() (`retry_attempts_ >= kMaxRetryAttempts`, with
 *   `const size_t kMaxRetryAttempts = 2`) — no reuse precondition for the
 *   HTTP/2 class. The 408 rule, HttpNetworkTransaction.cc:1634:
 *
 *     // On a 408 response from the server ("Request Timeout") on a stale socket,
 *     // retry the request for HTTP/1.1 but not HTTP/2 or QUIC because those
 *     // multiplex requests and have no need for 408.
 *     if (response_.headers->response_code() == HTTP_REQUEST_TIMEOUT &&
 *         HttpConnectionInfoToCoarse(response_.connection_info) ==
 *             HttpConnectionInfoCoarse::kHTTP1 &&
 *         stream_->IsConnectionReused()) {
 *
 *   There is NO method restriction anywhere in that path:
 *   ResetConnectionAndRequestForResend() rebuilds the request from the same
 *   data ("request_headers_.Clear(); next_state_ = STATE_CREATE_STREAM;
 *   // Resend the request."), so POST/PUT/DELETE resend exactly like GET.
 */

import {
    ConnectionClosedError as Http1ConnectionClosedError,
} from "@browsercore/http1";
import {
    ConnectionClosedError as Http2ConnectionClosedError,
    GoawayReceivedError,
    Http2PingTimeoutError,
    RstStreamError,
} from "@browsercore/http2";
import { TransportError } from "@browsercore/transport";
import { TlsAlertError, TlsDecryptError, TlsError, TlsHandshakeError } from "@browsercore/tls";
import { assertNever } from "./utils.js";

/**
 * Cap on connection-error resends per request: Chromium's
 * `kMaxRetryAttemptsOnConnectionErrors = 50` (net/http/http_network_transaction.h).
 * Chromium 140.0.7339.100 carries no separate constant anymore — the
 * connection-error class is bounded only by the reuse precondition
 * (ShouldResendRequest's comment above: a resend lands on a fresh connection,
 * which is never "reused", so the loop self-terminates). We keep the
 * belt-and-braces cap at the historical value of 50 so a pool that keeps
 * handing out dead entries can never loop forever.
 */
export const MAX_RESENDS_ON_CONNECTION_ERRORS = 50;

/**
 * Cap on HTTP/2 refused-stream-class resends per request: Chromium's
 * `kMaxRetryAttempts = 2` (http_network_transaction.cc:100, "Max number of
 * |retry_attempts| (excluding the initial request)"), applied by HandleIOError
 * to ERR_HTTP2_PING_FAILED and ERR_HTTP2_SERVER_REFUSED_STREAM (a graceful
 * GOAWAY with NO_ERROR, or RST_STREAM with REFUSED_STREAM) with NO reuse
 * precondition.
 */
export const MAX_RESENDS_REFUSED_STREAM = 2;

/**
 * Cap on 408 resends per request: Chromium fires the 408 resend once per
 * transaction (the resent request goes to a fresh socket, where a second 408
 * is a real server answer and must reach the caller — HttpNetworkTransaction.cc:1634).
 */
export const MAX_RESENDS_ON_REQUEST_TIMEOUT = 1;

/** HTTP 408 Request Timeout status code (RFC 9110 §15.5.9). */
const HTTP_REQUEST_TIMEOUT_STATUS = 408;

/** HTTP/2 error code NO_ERROR (0x0) — a graceful GOAWAY (RFC 7540 §7). */
const HTTP2_NO_ERROR = 0;

/** HTTP/2 error code REFUSED_STREAM (0x7) — the server refused the stream before processing (RFC 7540 §7). */
const HTTP2_REFUSED_STREAM = 0x7;

/** The wire protocol an attempt ran on — the PooledConnection discriminant. */
export type WireProtocol = "http1" | "http2";

/**
 * Which budget a resend consumes. Mirrors the two Chromium budget classes plus
 * the 408 rule: "connection-error" bounds at {@link MAX_RESENDS_ON_CONNECTION_ERRORS},
 * "refused-stream" at {@link MAX_RESENDS_REFUSED_STREAM}, "request-timeout-408"
 * at {@link MAX_RESENDS_ON_REQUEST_TIMEOUT}.
 */
export type ResendBudgetClass = "connection-error" | "refused-stream" | "request-timeout-408";

/** Why a request is being resent — named after the Chromium RetryReason it implements. */
export type ResendRetryReason =
    | "connection-closed-before-response"
    | "http2-goaway-no-error"
    | "http2-rst-refused-stream"
    | "http2-ping-failed"
    | "http2-connection-died"
    | "http-408-on-reused-connection";

/** Why a failed attempt is surfaced to the caller instead of resent. */
export type ResendReturnReason =
    | "opted-out"
    | "no-failure"
    | "response-started"
    | "fresh-connection"
    | "budget-exhausted"
    | "non-retryable-error"
    | "not-resendable-status";

/** The classifier's outcome: surface the attempt's result, or resend it. */
export type ResendDecision =
    | { readonly action: "return"; readonly reason: ResendReturnReason }
    | {
          readonly action: "resend";
          readonly reason: ResendRetryReason;
          readonly budgetClass: ResendBudgetClass;
      };

/** How many resends each budget class already consumed for this request. */
export interface ResendBudgetsUsed {
    readonly connectionErrors: number;
    readonly refusedStreams: number;
    readonly requestTimeouts: number;
}

/** What actually happened on one attempt — the classifier's raw material. */
export interface ResendAttemptOutcome {
    readonly protocol: WireProtocol;
    /** The attempt ran on a pooled connection the pool had handed out before (Chromium's IsConnectionReused). */
    readonly reused: boolean;
    /**
     * Response headers had been passed up before the failure — final headers,
     * or an interim 1xx (Chromium's HasReceivedResponse(): a 1xx resets
     * response_.headers to a fresh non-null object, http_network_transaction.cc
     * ≈1676, so a death after it is NOT resendable). Both protocols observe it
     * through a hook: http1's `onInformationalResponse` fires for each interim
     * 1xx drained before the final response, http2's `onResponseHeaders` fires
     * when a response HEADERS block (incl. a 1xx) is decoded.
     */
    readonly responseStarted: boolean;
    /** The attempt's rejection; undefined when the attempt resolved with a response. */
    readonly error: Error | undefined;
    /** The resolved response status; undefined when the attempt rejected. */
    readonly statusCode: number | undefined;
}

/** Input to {@link classifyResend} — everything the decision is a function of. */
export interface ResendClassificationInput {
    /** The retryOnStaleConnection resolution for this request (request option wins over client default). */
    readonly optedIn: boolean;
    readonly outcome: ResendAttemptOutcome;
    readonly budgetsUsed: ResendBudgetsUsed;
}

/**
 * Classify one finished attempt: resend it transparently or surface its
 * result. Total — every input combination yields a decision.
 *
 * Order of the decisions (first match wins): opt-out → resolved response
 * (only a 408 can resend) → response-started → error budget class → budgets.
 */
export function classifyResend(input: ResendClassificationInput): ResendDecision {
    if (!input.optedIn) {
        return { action: "return", reason: "opted-out" };
    }
    if (input.outcome.statusCode !== undefined) {
        return classifyResponseStatus(input.outcome.statusCode, input.outcome.protocol, input.outcome.reused, input.budgetsUsed);
    }
    if (input.outcome.error === undefined) {
        // Unreachable by construction (a total input has an error or a status),
        // but the classifier stays total without relying on that.
        return { action: "return", reason: "no-failure" };
    }
    if (input.outcome.responseStarted) {
        // Chromium keys HandleIOError on "errors received before final set of
        // response headers have been successfully parsed" — once the response
        // started, nothing is resendable (a body death must surface).
        return { action: "return", reason: "response-started" };
    }
    return classifyConnectionError(input.outcome.error, input.outcome.protocol, input.outcome.reused, input.budgetsUsed);
}

/** Classify a RESOLVED response — only the 408-on-reused-h1 rule can resend. */
function classifyResponseStatus(
    statusCode: number,
    protocol: WireProtocol,
    reused: boolean,
    budgetsUsed: ResendBudgetsUsed,
): ResendDecision {
    if (statusCode !== HTTP_REQUEST_TIMEOUT_STATUS) {
        return { action: "return", reason: "no-failure" };
    }
    // HttpNetworkTransaction.cc:1634: HTTP/1.1 only, reused socket only.
    if (protocol !== "http1" || !reused) {
        return { action: "return", reason: "not-resendable-status" };
    }
    if (budgetsUsed.requestTimeouts >= MAX_RESENDS_ON_REQUEST_TIMEOUT) {
        return { action: "return", reason: "budget-exhausted" };
    }
    return { action: "resend", reason: "http-408-on-reused-connection", budgetClass: "request-timeout-408" };
}

/** Classify a REJECTED attempt against the connection-error rule set. */
function classifyConnectionError(
    error: Error,
    protocol: WireProtocol,
    reused: boolean,
    budgetsUsed: ResendBudgetsUsed,
): ResendDecision {
    const budget = retryBudgetFor(error, protocol);
    if (budget === undefined) {
        return { action: "return", reason: "non-retryable-error" };
    }
    // R1a: the connection-error class resends ONLY off a reused connection
    // (Chromium's ShouldResendRequest: "connection_is_proven &&"). The
    // refused-stream class (R3) has NO reuse precondition.
    if (budget.budgetClass === "connection-error" && !reused) {
        return { action: "return", reason: "fresh-connection" };
    }
    if (!budgetAvailable(budget.budgetClass, budgetsUsed)) {
        return { action: "return", reason: "budget-exhausted" };
    }
    return { action: "resend", reason: budget.reason, budgetClass: budget.budgetClass };
}

/** Whether the named budget class still has resend credit for this request. */
function budgetAvailable(budgetClass: ResendBudgetClass, budgetsUsed: ResendBudgetsUsed): boolean {
    switch (budgetClass) {
        case "connection-error":
            return budgetsUsed.connectionErrors < MAX_RESENDS_ON_CONNECTION_ERRORS;
        case "refused-stream":
            return budgetsUsed.refusedStreams < MAX_RESENDS_REFUSED_STREAM;
        case "request-timeout-408":
            return budgetsUsed.requestTimeouts < MAX_RESENDS_ON_REQUEST_TIMEOUT;
        /* istanbul ignore next: unreachable — the cases above are exhaustive over ResendBudgetClass */
        default:
            return assertNever(budgetClass);
    }
}

/**
 * Map a rejection to the budget class it would consume, or undefined when the
 * error is not resendable at all. One decision per error family:
 *
 * - http1: ONLY ConnectionClosedError (transport closed with no/partial
 *   headers, write failure on a dead connection, request refused on an
 *   already-closed connection). ResponseTruncatedError means headers WERE
 *   received → surfaced before this point; every other http1 error (protocol/
 *   decoding errors, which abandon the connection) is not resent.
 * - http2: graceful GOAWAY (NO_ERROR), RST_STREAM (REFUSED_STREAM) and the
 *   ping failure take the refused-stream budget; http2's ConnectionClosedError
 *   and the underlying transport/TLS failure — which http2's fatal path passes
 *   through UN-wrapped (connection.ts handleFatal: `manager.abortAll(err)`)
 *   — take the connection-error budget. FrameParseError, HpackError,
 *   ResponseHeadersHookError, non-graceful GOAWAY and any other RST_STREAM
 *   code are not resent. FetchTimeoutError and AbortError match nothing here
 *   by construction (a timeout is not a connection error; an aborted request
 *   is never resent).
 */
function retryBudgetFor(
    error: Error,
    protocol: WireProtocol,
): { readonly budgetClass: ResendBudgetClass; readonly reason: ResendRetryReason } | undefined {
    if (protocol === "http1") {
        return error instanceof Http1ConnectionClosedError
            ? { budgetClass: "connection-error", reason: "connection-closed-before-response" }
            : undefined;
    }
    if (error instanceof GoawayReceivedError) {
        // Non-graceful GOAWAY (any code but NO_ERROR) is a real protocol
        // failure: surface it.
        return error.errorCode === HTTP2_NO_ERROR
            ? { budgetClass: "refused-stream", reason: "http2-goaway-no-error" }
            : undefined;
    }
    if (error instanceof RstStreamError) {
        return error.errorCode === HTTP2_REFUSED_STREAM
            ? { budgetClass: "refused-stream", reason: "http2-rst-refused-stream" }
            : undefined;
    }
    if (error instanceof Http2PingTimeoutError) {
        return { budgetClass: "refused-stream", reason: "http2-ping-failed" };
    }
    if (error instanceof Http2ConnectionClosedError) {
        return { budgetClass: "connection-error", reason: "http2-connection-died" };
    }
    // The unwrapped transport/TLS death of an h2 session (handleFatal passes
    // the REAL error through): match the base classes of the packages that
    // produce those errors, exactly the errors a real dial/TLS stack throws.
    if (
        error instanceof TransportError ||
        error instanceof TlsError ||
        error instanceof TlsHandshakeError ||
        error instanceof TlsDecryptError ||
        error instanceof TlsAlertError
    ) {
        return { budgetClass: "connection-error", reason: "http2-connection-died" };
    }
    return undefined;
}

/** Name of the single event emitted on the injected EventProvider per resend. */
export const REQUEST_RESEND_EVENT = "requestResend";

/** The event name as a type for consumers subscribing via typed surfaces. */
export type RequestResendEventName = typeof REQUEST_RESEND_EVENT;

/**
 * Frozen payload emitted once per resend on the injected EventProvider under
 * {@link REQUEST_RESEND_EVENT}. Fetch has no logger; this event is the
 * observability surface (no console output anywhere in fetch).
 */
export interface RequestResendEvent {
    /** 1-based number of the attempt that just failed (the resend is attempt+1). */
    readonly attempt: number;
    /** Which budget the resend consumes. */
    readonly budgetClass: ResendBudgetClass;
    /** Why — the Chromium RetryReason this resend implements. */
    readonly reason: ResendRetryReason;
    /** Wire protocol the failed attempt spoke. */
    readonly protocol: WireProtocol;
    /** Whether the failed attempt ran on a pooled (previously used) connection. */
    readonly connectionReused: boolean;
    /** Whether response headers had started before the failure. */
    readonly responseStarted: boolean;
    /** HTTP method of the resent request. */
    readonly method: string;
    /** Host (and non-default port) the connection targeted. */
    readonly host: string;
    /** Request target (path + query) of the resent request. */
    readonly path: string;
    /**
     * The error's kind/name chain: the failing error's `kind` (typed errors
     * from http1/http2/transport/tls/fetch all carry one) or `name`, walking
     * `cause` — bounded so a pathological cause loop cannot hang the emit.
     */
    readonly errorKinds: readonly string[];
}

/** A `kind`-carrying error — the shape every typed error in the stack has. */
interface KindCarrier {
    readonly kind?: unknown;
}

/** Upper bound on the walked `cause` chain — a defensive guard, not a spec value. */
const ERROR_KIND_CHAIN_LIMIT = 8;

/**
 * Collect the error's kind/name chain for the resend event payload: the
 * failing error's `kind` discriminator (typed errors) or `name` (plain
 * errors), then its `cause` chain, bounded at {@link ERROR_KIND_CHAIN_LIMIT}.
 */
export function errorKindChain(error: Error): readonly string[] {
    const chain: string[] = [];
    let current: Error | undefined = error;
    while (current !== undefined && chain.length < ERROR_KIND_CHAIN_LIMIT) {
        const kind = (current as KindCarrier).kind;
        chain.push(typeof kind === "string" ? kind : current.name);
        const cause: unknown = current.cause;
        current = cause instanceof Error ? cause : undefined;
    }
    return chain;
}
