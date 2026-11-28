/**
 * Decision table for the PURE resend classifier (src/retry.ts).
 *
 * classifyResend is a total function of (outcome, budgets used, opt-in) —
 * this suite pins every input combination: each error class of the stack ×
 * reused {true, false} × responseStarted {true, false} × budgets
 * {available, exhausted} × opt-in/out, plus the resolved-response (408) rule
 * and the named budget constants. client.ts only loops on these decisions;
 * the behavioural end-to-end coverage lives in the sibling
 * stale-connection-retry*.test.ts files.
 */
import { describe, expect, it } from "vitest";
import {
    ConnectionClosedError as Http1ConnectionClosedError,
    InvalidResponseError as Http1InvalidResponseError,
    ResponseTruncatedError as Http1ResponseTruncatedError,
} from "@browsercore/http1";
import {
    ConnectionClosedError as Http2ConnectionClosedError,
    FrameParseError,
    GoawayReceivedError,
    Http2PingTimeoutError,
    MalformedHeadersError,
    ResponseHeadersHookError,
    RstStreamError,
    StreamClosedError,
    type Http2StreamId,
} from "@browsercore/http2";
import { TransportError } from "@browsercore/transport";
import { TlsAlertError, TlsDecryptError, TlsError, TlsHandshakeError } from "@browsercore/tls";
import {
    MAX_RESENDS_ON_CONNECTION_ERRORS,
    MAX_RESENDS_ON_REQUEST_TIMEOUT,
    MAX_RESENDS_REFUSED_STREAM,
    classifyResend,
    errorKindChain,
    type ResendBudgetsUsed,
    type ResendClassificationInput,
    type WireProtocol,
} from "../src/retry.js";
import { AbortError, FetchProxyError, FetchTimeoutError } from "../src/errors.js";

/** Zero budgets — every class has full credit. */
const FULL_BUDGETS: ResendBudgetsUsed = { connectionErrors: 0, refusedStreams: 0, requestTimeouts: 0 };

/** Build a classification input with per-field overrides. */
function input(overrides: {
    optedIn?: boolean;
    protocol?: WireProtocol;
    reused?: boolean;
    responseStarted?: boolean;
    error?: Error | undefined;
    statusCode?: number | undefined;
    budgetsUsed?: ResendBudgetsUsed;
}): ResendClassificationInput {
    return {
        optedIn: overrides.optedIn ?? true,
        outcome: {
            protocol: overrides.protocol ?? "http1",
            reused: overrides.reused ?? true,
            responseStarted: overrides.responseStarted ?? false,
            error: overrides.error,
            statusCode: overrides.statusCode,
        },
        budgetsUsed: overrides.budgetsUsed ?? FULL_BUDGETS,
    };
}

describe("resend classifier — the named Chromium budget constants are pinned", () => {
    it("connection-error cap is Chromium's kMaxRetryAttemptsOnConnectionErrors (50)", () => {
        expect(MAX_RESENDS_ON_CONNECTION_ERRORS).toBe(50);
    });
    it("refused-stream cap is Chromium's kMaxRetryAttempts (2)", () => {
        expect(MAX_RESENDS_REFUSED_STREAM).toBe(2);
    });
    it("the 408 rule allows exactly one resend", () => {
        expect(MAX_RESENDS_ON_REQUEST_TIMEOUT).toBe(1);
    });
});

describe("resend classifier — opt-out dominates", () => {
    it("opted out: every input returns without a resend, even a textbook resendable failure", () => {
        const textbook = new Http1ConnectionClosedError(0);
        for (const reused of [true, false]) {
            for (const responseStarted of [true, false]) {
                const decision = classifyResend(input({ optedIn: false, error: textbook, reused, responseStarted }));
                expect(decision).toEqual({ action: "return", reason: "opted-out" });
            }
        }
        const decision408 = classifyResend(input({ optedIn: false, statusCode: 408, reused: true }));
        expect(decision408).toEqual({ action: "return", reason: "opted-out" });
    });
});

describe("resend classifier — http/1.1 error classes × reused × responseStarted × budgets", () => {
    const closed = (): Error => new Http1ConnectionClosedError(0);

    it("ConnectionClosedError + reused + not started + budget: RESEND (the R1 core)", () => {
        expect(classifyResend(input({ error: closed(), reused: true }))).toEqual({
            action: "resend",
            reason: "connection-closed-before-response",
            budgetClass: "connection-error",
        });
    });

    it("ConnectionClosedError + FRESH connection: return (Chromium's connection_is_proven)", () => {
        expect(classifyResend(input({ error: closed(), reused: false }))).toEqual({
            action: "return",
            reason: "fresh-connection",
        });
    });

    it("ConnectionClosedError + response started: return (HasReceivedResponse)", () => {
        expect(classifyResend(input({ error: closed(), reused: true, responseStarted: true }))).toEqual({
            action: "return",
            reason: "response-started",
        });
    });

    it("ConnectionClosedError + budget at the cap (50 used): return; 49 used: resend", () => {
        expect(classifyResend(input({ error: closed(), reused: true, budgetsUsed: { ...FULL_BUDGETS, connectionErrors: MAX_RESENDS_ON_CONNECTION_ERRORS } }))).toEqual({
            action: "return",
            reason: "budget-exhausted",
        });
        expect(classifyResend(input({ error: closed(), reused: true, budgetsUsed: { ...FULL_BUDGETS, connectionErrors: MAX_RESENDS_ON_CONNECTION_ERRORS - 1 } }))).toEqual({
            action: "resend",
            reason: "connection-closed-before-response",
            budgetClass: "connection-error",
        });
    });

    it("ResponseTruncatedError: never resent, reused or not (headers WERE received)", () => {
        const truncated = new Http1ResponseTruncatedError(200, { framing: "chunked" });
        for (const reused of [true, false]) {
            expect(classifyResend(input({ error: truncated, reused }))).toEqual({
                action: "return",
                reason: "non-retryable-error",
            });
        }
    });

    it("InvalidResponseError (a desynchronising protocol error): never resent", () => {
        expect(classifyResend(input({ error: new Http1InvalidResponseError("<html>"), reused: true }))).toEqual({
            action: "return",
            reason: "non-retryable-error",
        });
    });
});

describe("resend classifier — non-connection failures are never resent", () => {
    const cases: Array<[string, Error]> = [
        ["FetchTimeoutError", new FetchTimeoutError(1_000)],
        ["AbortError", new AbortError("aborted")],
        ["FetchProxyError (proxy handshake)", new FetchProxyError("tunnel refused", { proxyKind: "ProxyTunnelError" })],
        ["plain Error", new Error("anything else")],
    ];
    for (const [name, error] of cases) {
        it(`${name}: not resendable, on either protocol, reused or fresh`, () => {
            for (const protocol of ["http1", "http2"] as const) {
                for (const reused of [true, false]) {
                    expect(classifyResend(input({ error, protocol, reused }))).toEqual({
                        action: "return",
                        reason: "non-retryable-error",
                    });
                }
            }
        });
    }
});

describe("resend classifier — http/2 error classes (R3 refused-stream class + connection-error class)", () => {
    const streamId = 1 as Http2StreamId;

    it("graceful GOAWAY (NO_ERROR): RESEND on the refused-stream budget — even on a FRESH connection (R3 has no reuse precondition)", () => {
        const goaway = new GoawayReceivedError(streamId, 0, new Uint8Array(0));
        for (const reused of [true, false]) {
            expect(classifyResend(input({ error: goaway, protocol: "http2", reused }))).toEqual({
                action: "resend",
                reason: "http2-goaway-no-error",
                budgetClass: "refused-stream",
            });
        }
    });

    it("RST_STREAM REFUSED_STREAM (0x7): RESEND on the refused-stream budget, fresh or reused", () => {
        const rst = new RstStreamError(streamId, 7);
        for (const reused of [true, false]) {
            expect(classifyResend(input({ error: rst, protocol: "http2", reused }))).toEqual({
                action: "resend",
                reason: "http2-rst-refused-stream",
                budgetClass: "refused-stream",
            });
        }
    });

    it("RST_STREAM with any OTHER code, and non-graceful GOAWAY: NOT resent", () => {
        const rst = new RstStreamError(streamId, 2);
        const goaway = new GoawayReceivedError(streamId, 2, new Uint8Array(0));
        for (const error of [rst, goaway]) {
            expect(classifyResend(input({ error, protocol: "http2", reused: true }))).toEqual({
                action: "return",
                reason: "non-retryable-error",
            });
        }
    });

    it("Http2PingTimeoutError: RESEND on the refused-stream budget; exhausted at 2 used, available at 1", () => {
        const ping = new Http2PingTimeoutError(5_000, 1_000);
        expect(classifyResend(input({ error: ping, protocol: "http2", reused: false }))).toEqual({
            action: "resend",
            reason: "http2-ping-failed",
            budgetClass: "refused-stream",
        });
        expect(classifyResend(input({ error: ping, protocol: "http2", budgetsUsed: { ...FULL_BUDGETS, refusedStreams: MAX_RESENDS_REFUSED_STREAM } }))).toEqual({
            action: "return",
            reason: "budget-exhausted",
        });
        expect(classifyResend(input({ error: ping, protocol: "http2", budgetsUsed: { ...FULL_BUDGETS, refusedStreams: MAX_RESENDS_REFUSED_STREAM - 1 } }))).toEqual({
            action: "resend",
            reason: "http2-ping-failed",
            budgetClass: "refused-stream",
        });
    });

    it("http2's ConnectionClosedError: the CONNECTION-ERROR class — reused required, cap 50", () => {
        const closed = new Http2ConnectionClosedError();
        expect(classifyResend(input({ error: closed, protocol: "http2", reused: true }))).toEqual({
            action: "resend",
            reason: "http2-connection-died",
            budgetClass: "connection-error",
        });
        expect(classifyResend(input({ error: closed, protocol: "http2", reused: false }))).toEqual({
            action: "return",
            reason: "fresh-connection",
        });
        expect(classifyResend(input({ error: closed, protocol: "http2", reused: true, budgetsUsed: { ...FULL_BUDGETS, connectionErrors: MAX_RESENDS_ON_CONNECTION_ERRORS } }))).toEqual({
            action: "return",
            reason: "budget-exhausted",
        });
    });

    it("the UN-WRAPPED transport/TLS deaths of an h2 session: the connection-error class", () => {
        const transportDeaths: Array<[string, Error]> = [
            ["TransportError", new TransportError("remote closed before read delivered")],
            ["TlsError", new TlsError("record layer failure")],
            ["TlsHandshakeError", new TlsHandshakeError("application", {})],
            ["TlsDecryptError", new TlsDecryptError("AES-128-GCM")],
            ["TlsAlertError", new TlsAlertError("fatal", 40)],
        ];
        for (const [name, error] of transportDeaths) {
            expect(classifyResend(input({ error, protocol: "http2", reused: true })), name).toEqual({
                action: "resend",
                reason: "http2-connection-died",
                budgetClass: "connection-error",
            });
            expect(classifyResend(input({ error, protocol: "http2", reused: false })), name).toEqual({
                action: "return",
                reason: "fresh-connection",
            });
        }
    });

    it("h2 fatal frame/hook errors and stream errors are NOT resent (protocol failures surface)", () => {
        const fatal: Array<[string, Error]> = [
            ["FrameParseError", new FrameParseError(0)],
            ["MalformedHeadersError", new MalformedHeadersError(streamId, ":path")],
            ["ResponseHeadersHookError", new ResponseHeadersHookError(streamId)],
            ["StreamClosedError", new StreamClosedError(streamId)],
        ];
        for (const [name, error] of fatal) {
            const decision = classifyResend(input({ error, protocol: "http2", reused: true }));
            expect(decision, name).toEqual({ action: "return", reason: "non-retryable-error" });
        }
    });
});

describe("resend classifier — the 408 rule (R5: h1 + reused + once)", () => {
    it("408 on a reused http/1.1 connection with budget: RESEND", () => {
        expect(classifyResend(input({ statusCode: 408, protocol: "http1", reused: true }))).toEqual({
            action: "resend",
            reason: "http-408-on-reused-connection",
            budgetClass: "request-timeout-408",
        });
    });

    it("408 on a FRESH http/1.1 connection: returned", () => {
        expect(classifyResend(input({ statusCode: 408, protocol: "http1", reused: false }))).toEqual({
            action: "return",
            reason: "not-resendable-status",
        });
    });

    it("408 on http/2 (reused or not): returned — h2 multiplexes, no 408 retry", () => {
        for (const reused of [true, false]) {
            expect(classifyResend(input({ statusCode: 408, protocol: "http2", reused }))).toEqual({
                action: "return",
                reason: "not-resendable-status",
            });
        }
    });

    it("a second 408 (budget of one used): returned", () => {
        expect(classifyResend(input({ statusCode: 408, protocol: "http1", reused: true, budgetsUsed: { ...FULL_BUDGETS, requestTimeouts: MAX_RESENDS_ON_REQUEST_TIMEOUT } }))).toEqual({
            action: "return",
            reason: "budget-exhausted",
        });
    });

    it("any other status resolves the dispatch (no-failure)", () => {
        for (const status of [200, 302, 404, 500]) {
            expect(classifyResend(input({ statusCode: status, protocol: "http1", reused: true }))).toEqual({
                action: "return",
                reason: "no-failure",
            });
        }
    });

    it("a degenerate outcome (no error, no status — representable input) resolves: the classifier is total", () => {
        expect(classifyResend(input({ error: undefined, statusCode: undefined, protocol: "http1", reused: true }))).toEqual({
            action: "return",
            reason: "no-failure",
        });
    });
});

describe("resend classifier — payload helpers", () => {
    it("errorKindChain walks kind then cause, switching to name for plain errors, bounded", () => {
        const root = new FetchProxyError("tunnel refused", { proxyKind: "ProxyTunnelError" });
        expect(errorKindChain(root)).toEqual(["FetchProxyError"]);
        const wrapped = new Error("outer");
        Object.assign(wrapped, { cause: root });
        expect(errorKindChain(wrapped)).toEqual(["Error", "FetchProxyError"]);
        // Self-referential cause: the bound keeps this total.
        const looper = new Error("loop") as Error & { cause: Error };
        looper.cause = looper;
        expect(errorKindChain(looper)).toHaveLength(8);
    });
});
