/**
 * Stale-connection resend — HTTP/2 tests, two layers:
 *
 * 1. WIRE level: a real @browsercore/http2 connection (connectHttp2, real
 *    HPACK + frames) over an in-memory pair, driven by a scripted server
 *    that answers the request HEADERS with GOAWAY / RST_STREAM / a real
 *    response / an abrupt close. These prove the typed error classes and the
 *    onResponseHeaders hook behave exactly as the classifier expects them to
 *    on the real stack.
 *
 * 2. CLIENT level: the dispatch resend loop over a scripted pool (same seam
 *    client-h2.test.ts uses — the transportFactory seam is http1-only, h2
 *    arrives only via ALPN on the real TLS path, so the pool is the only
 *    injectable h2 boundary). These prove WHICH h2 failures resend (graceful
 *    GOAWAY, REFUSED_STREAM, ping timeout — Chromium's
 *    ERR_HTTP2_SERVER_REFUSED_STREAM / ERR_HTTP2_PING_FAILED class, cap 2,
 *    no reuse precondition), which do not (non-graceful GOAWAY, anything
 *    after response headers, the 408 rule excluded for h2), and the budget.
 */
import { describe, expect, it, vi } from "vitest";
import {
    ConnectionClosedError as Http2ConnectionClosedError,
    DecodedHeadersImpl,
    FRAME_HEADER_LENGTH,
    GoawayReceivedError,
    HpackEncoder,
    Http2PingTimeoutError,
    RstStreamError,
    connectHttp2,
    parseFrame,
    parseFrameHeader,
    serializeFrame,
    type Frame,
    type Http2Connection,
    type Http2ConnectionId,
    type Http2Request,
    type Http2Response,
    type Http2StreamId,
} from "@browsercore/http2";
import { TransportError, type Transport } from "@browsercore/transport";
import { deterministicCrypto as crypto } from "./helpers/test-crypto.js";
import { stubEvents, type stubEvents as StubEvents } from "./helpers/test-platform.js";
import { H2FakeTransport } from "./h2-server.js";
import { createClient } from "../src/client.js";
import { FetchError } from "../src/errors.js";
import { REQUEST_RESEND_EVENT, type RequestResendEvent } from "../src/index.js";
import { bounded } from "./helpers/bounded.js";

// ---------------------------------------------------------------------------
// Client-level pool mock: every createClient() in this file gets a scripted
// pool (see file doc — the transportFactory seam cannot produce h2 conns).
// ---------------------------------------------------------------------------

const fakePool = {
    getConnection: vi.fn(),
    release: vi.fn(),
    teardown: vi.fn(),
    drain: vi.fn().mockResolvedValue(undefined),
};

vi.mock("../src/pool.js", () => ({
    createPool: () => fakePool,
}));

// ---------------------------------------------------------------------------
// Wire-level scripted HTTP/2 server.
// ---------------------------------------------------------------------------

/** The fixed client connection preface string (RFC 7540 §3.5). */
const CLIENT_PREFACE = new TextEncoder().encode("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

/**
 * Consumes the connection preface + SETTINGS handshake, ACKs PINGs, and hands
 * every request HEADERS frame to the test's script — which then decides what
 * goes back on the wire (GOAWAY, RST_STREAM, a response, nothing).
 */
class ScriptedH2Server {
    private buffer: Uint8Array = new Uint8Array(0);
    private prefaceConsumed = false;
    private closed = false;
    private readonly waiters: Array<() => void> = [];

    public constructor(
        private readonly transport: H2FakeTransport,
        private readonly onRequest: (streamId: Http2StreamId) => void,
    ) {
        transport.on("data", (chunk: Uint8Array) => {
            this.buffer = concatBytes(this.buffer, chunk);
            const waiter = this.waiters.shift();
            if (waiter !== undefined) waiter();
        });
        transport.on("close", () => {
            this.closed = true;
            for (const waiter of this.waiters) waiter();
            this.waiters.length = 0;
        });
        void this.loop();
    }

    public writeFrame(frame: Frame): void {
        void this.transport.write(serializeFrame(frame));
    }

    /** Drop the connection the way a dead server would. */
    public kill(): void {
        void this.transport.close();
    }

    private async loop(): Promise<void> {
        for (;;) {
            const frame = await this.readFrame();
            if (frame === undefined) return;
            this.handleFrame(frame);
        }
    }

    private readFrame(): Promise<Frame | undefined> {
        return new Promise<Frame | undefined>((resolve) => {
            const tryResolve = (): void => {
                if (!this.prefaceConsumed) {
                    if (this.buffer.length < CLIENT_PREFACE.length) {
                        if (this.closed) {
                            resolve(undefined);
                            return;
                        }
                        this.waiters.push(() => tryResolve());
                        return;
                    }
                    this.buffer = this.buffer.slice(CLIENT_PREFACE.length);
                    this.prefaceConsumed = true;
                }
                if (this.buffer.length < FRAME_HEADER_LENGTH) {
                    if (this.closed) {
                        resolve(undefined);
                        return;
                    }
                    this.waiters.push(() => tryResolve());
                    return;
                }
                const header = parseFrameHeader(this.buffer);
                const total = FRAME_HEADER_LENGTH + header.length;
                if (this.buffer.length < total) {
                    if (this.closed) {
                        resolve(undefined);
                        return;
                    }
                    this.waiters.push(() => tryResolve());
                    return;
                }
                const frame = parseFrame(this.buffer.subarray(0, total));
                this.buffer = this.buffer.slice(total);
                resolve(frame);
            };
            tryResolve();
        });
    }

    private handleFrame(frame: Frame): void {
        switch (frame.type) {
            case 0x4: // SETTINGS
                if (!frame.ack) {
                    this.writeFrame({ type: 0x4, flags: 0x1, streamId: 0 as Http2StreamId, ack: true, settings: {} });
                }
                return;
            case 0x6: // PING
                if (!frame.ack) {
                    this.writeFrame({ type: 0x6, flags: 0x1, streamId: 0 as Http2StreamId, ack: true, opaqueData: frame.opaqueData });
                }
                return;
            case 0x1: { // HEADERS — the request; the script answers.
                this.onRequest(frame.streamId);
                return;
            }
            default:
                return;
        }
    }
}

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
    const out = new Uint8Array(a.length + b.length);
    out.set(a, 0);
    out.set(b, a.length);
    return out;
}

/** Encode a `:status` HEADERS block with END_HEADERS. */
function headersFrame(streamId: Http2StreamId, status: number): Frame {
    const encoder = new HpackEncoder({ useHuffman: true });
    const payload = encoder.encode([{ name: ":status", value: String(status), indexing: false }]);
    return { type: 0x1, flags: 0x4, streamId, endHeaders: true, endStream: false, padded: false, payload };
}

/** A DATA frame, optionally ending the stream. */
function dataFrame(streamId: Http2StreamId, body: string, endStream: boolean): Frame {
    return { type: 0x0, flags: endStream ? 0x1 : 0x0, streamId, payload: new TextEncoder().encode(body) };
}

/**
 * A GOAWAY frame with the given error code. lastStreamId is 0: every real
 * stream we open (odd ids ≥ 1) was opened AFTER that, so the http2 layer
 * fails it with GoawayReceivedError — a server retiring the whole connection
 * without serving our request (handleGoaway rejects id > lastStreamId).
 */
function goawayFrame(errorCode: number): Frame {
    return { type: 0x7, flags: 0, streamId: 0 as Http2StreamId, lastStreamId: 0 as Http2StreamId, errorCode, debugData: new Uint8Array(0) };
}

describe("stale connection resend — http/2 wire level (real frames)", () => {
    async function wireDispatch(
        onResponseHeaders: (() => void) | undefined,
        script: (server: ScriptedH2Server, streamId: Http2StreamId) => void,
    ): Promise<{ promise: Promise<Http2Response>; conn: Http2Connection }> {
        const events = stubEvents();
        const pair = H2FakeTransport.pair();
        const server = new ScriptedH2Server(pair.server, (streamId) => script(server, streamId));
        const conn = await connectHttp2({ transport: pair.client, crypto, events });
        const promise = conn.request({
            method: "GET",
            scheme: "https",
            authority: "example.com",
            path: "/h2",
            headers: new Map(),
            body: undefined,
            // The conditional spread keeps the hook absent (not undefined)
            // when the test does not observe it — exactOptionalPropertyTypes.
            ...(onResponseHeaders === undefined ? {} : { onResponseHeaders }),
        });
        return { promise, conn };
    }

    it("a graceful GOAWAY (NO_ERROR) before any response rejects with GoawayReceivedError errorCode 0", async () => {
        let responseStarted = false;
        const { promise, conn } = await wireDispatch(
            () => {
                responseStarted = true;
            },
            (server) => {
                server.writeFrame(goawayFrame(0));
            },
        );
        try {
            const err = await bounded(promise, "GOAWAY rejection").catch((e: unknown) => e);
            expect(err).toBeInstanceOf(GoawayReceivedError);
            expect((err as GoawayReceivedError).errorCode).toBe(0);
            // The hook never fired: no response headers were decoded.
            expect(responseStarted).toBe(false);
        } finally {
            await conn.close();
        }
    });

    it("RST_STREAM REFUSED_STREAM before headers rejects with RstStreamError errorCode 7 and no hook", async () => {
        let responseStarted = false;
        const { promise, conn } = await wireDispatch(
            () => {
                responseStarted = true;
            },
            (server, streamId) => {
                server.writeFrame({ type: 0x3, flags: 0, streamId, errorCode: 7 });
            },
        );
        try {
            const err = await bounded(promise, "RST_STREAM rejection").catch((e: unknown) => e);
            expect(err).toBeInstanceOf(RstStreamError);
            expect((err as RstStreamError).errorCode).toBe(7);
            expect(responseStarted).toBe(false);
        } finally {
            await conn.close();
        }
    });

    it("a NON-graceful GOAWAY (INTERNAL_ERROR) rejects with the error code preserved", async () => {
        const { promise, conn } = await wireDispatch(
            undefined,
            (server) => {
                server.writeFrame(goawayFrame(2));
            },
        );
        try {
            const err = await bounded(promise, "non-graceful GOAWAY rejection").catch((e: unknown) => e);
            expect(err).toBeInstanceOf(GoawayReceivedError);
            expect((err as GoawayReceivedError).errorCode).toBe(2);
        } finally {
            await conn.close();
        }
    });

    it("an interim 1xx HEADERS block then connection death: the hook fired (HasReceivedResponse counts the interim)", async () => {
        // Chromium ≈1676 counts an interim response as "response received" —
        // the http2 hook must fire on a real 1xx HEADERS frame, not only on
        // the final one (this is the h2 half of the "no informational
        // response" resend clause).
        let responseStarted = false;
        const { promise, conn } = await wireDispatch(
            () => {
                responseStarted = true;
            },
            (server, streamId) => {
                // A 103 Early Hints HEADERS block (END_HEADERS, no
                // END_STREAM — the stream stays open awaiting the final
                // response), then the session dies before it.
                server.writeFrame(headersFrame(streamId, 103));
                setTimeout(() => {
                    server.kill();
                }, 0);
            },
        );
        try {
            await expect(bounded(promise, "death after 1xx to surface")).rejects.toThrow();
            expect(responseStarted).toBe(true);
        } finally {
            await conn.close();
        }
    });

    it("session dies mid-body AFTER response headers: the hook fired (responseStarted) and the failure surfaces", async () => {
        let responseStarted = false;
        const { promise, conn } = await wireDispatch(
            () => {
                responseStarted = true;
            },
            (server, streamId) => {
                // Real response headers, then a DATA frame WITHOUT
                // END_STREAM, then — after the client has consumed those
                // frames (one macrotask) — kill the transport: a truncated
                // h2 body. The response HAS started, which forbids a resend.
                server.writeFrame(headersFrame(streamId, 200));
                server.writeFrame(dataFrame(streamId, "par", false));
                setTimeout(() => {
                    server.kill();
                }, 0);
            },
        );
        try {
            await expect(bounded(promise, "mid-body death to surface")).rejects.toThrow();
            // The hook DID fire — this is the signal that forbids a resend.
            expect(responseStarted).toBe(true);
        } finally {
            await conn.close();
        }
    });
});

// ---------------------------------------------------------------------------
// Client level: scripted pool + scripted http2 connections.
// ---------------------------------------------------------------------------

/** A never-touched Transport stand-in for the scripted pooled entry. */
function unusedTransport(): Transport {
    const fake: Transport = {
        id: "h2-scripted-transport" as Transport["id"],
        state: { state: "open" },
        on: () => {},
        once: () => {},
        off: () => {},
        removeListener: () => {},
        emit: () => false,
        listenerCount: () => 0,
        removeAllListeners: () => {},
        write: () => Promise.resolve(),
        read: () => new Promise<Uint8Array>(() => {}),
        close: () => Promise.resolve(),
    };
    return fake;
}

/** Build a fake Http2Connection whose request() runs the scripted behavior. */
function scriptedH2Conn(
    name: string,
    behavior: (req: Http2Request) => Promise<Http2Response>,
): Http2Connection {
    return {
        id: name as Http2ConnectionId,
        settings: {},
        request: behavior,
        async goaway(): Promise<void> {},
        async ping(): Promise<bigint> {
            return 0n;
        },
        async close(): Promise<void> {},
        async waitForSettingsAck(_timeoutMs: number): Promise<void> {},
    };
}

const okH2Response = (): Http2Response => ({
    statusCode: 200,
    headers: new DecodedHeadersImpl([{ name: "content-type", value: "text/plain" }]),
    body: new TextEncoder().encode("ok"),
});

const goawayNoError = (): Promise<Http2Response> =>
    Promise.reject(new GoawayReceivedError(1 as Http2StreamId, 0, new Uint8Array(0)));

/**
 * Script the mocked pool: the Nth getConnection returns a NEW scripted conn
 * running behaviors[N] (an exhausted script rejects loudly, failing the test
 * for the right reason). `firstReused` decides the first take's reuse flag —
 * the resent attempt always dials fresh (reused=false), exactly like the
 * real pool does after a teardown.
 */
function scriptPoolTakes(
    behaviors: Array<(req: Http2Request) => Promise<Http2Response>>,
    firstReused: boolean,
): { conns: Http2Connection[] } {
    const conns: Http2Connection[] = [];
    fakePool.getConnection.mockReset();
    fakePool.getConnection.mockImplementation(async () => {
        const index = conns.length;
        const conn = scriptedH2Conn(
            `h2-conn-${index}`,
            behaviors[index] ?? (() => Promise.reject(new Error("pool script exhausted: unexpected extra take"))),
        );
        conns.push(conn);
        return { protocol: "http2" as const, id: conn.id, conn, transport: unusedTransport(), reused: index === 0 ? firstReused : false };
    });
    return { conns };
}

/** A client over the mocked pool + its event bus with a resend sink. */
function makeH2Client(): { client: ReturnType<typeof createClient>; events: ReturnType<typeof StubEvents>; resends: RequestResendEvent[] } {
    const events = stubEvents();
    const resends: RequestResendEvent[] = [];
    events.on(REQUEST_RESEND_EVENT, (payload: unknown) => {
        resends.push(payload as RequestResendEvent);
    });
    return { client: createClient({ events, tls: { certificateVerification: "none" } }), events, resends };
}

describe("stale connection resend — http/2 client level (scripted pool)", () => {
    it("graceful GOAWAY (NO_ERROR) before response: resent on a NEW session and succeeds", async () => {
        const { conns } = scriptPoolTakes([goawayNoError, () => Promise.resolve(okH2Response())], true);
        const { client } = makeH2Client();
        try {
            const response = await bounded(client.fetch("https://example.com/h2"), "h2 GOAWAY resend to resolve");
            expect(response.status).toBe(200);
            // Two takes: the failed session + the NEW session the request was
            // resent on (distinct conn objects — a new session, never the
            // dead one).
            expect(fakePool.getConnection).toHaveBeenCalledTimes(2);
            expect(conns).toHaveLength(2);
            expect(conns[0]).not.toBe(conns[1]);
            // The failed connection was torn down, never released for reuse.
            expect(fakePool.teardown).toHaveBeenCalledTimes(1);
        } finally {
            await client.close();
        }
    });

    it("non-graceful GOAWAY surfaces — no resend, one take, no event", async () => {
        scriptPoolTakes([
            () => Promise.reject(new GoawayReceivedError(1 as Http2StreamId, 2, new Uint8Array(0))),
        ], true);
        const { client, resends } = makeH2Client();
        try {
            await expect(bounded(client.fetch("https://example.com/h2"), "non-graceful GOAWAY to surface")).rejects.toThrow(FetchError);
            expect(fakePool.getConnection).toHaveBeenCalledTimes(1);
            expect(resends).toHaveLength(0);
        } finally {
            await client.close();
        }
    });

    it("RST_STREAM REFUSED_STREAM before headers: resent; after response headers: NOT resent", async () => {
        // BEFORE headers (hook silent): the refused-stream class resends.
        const before = scriptPoolTakes(
            [
                () => Promise.reject(new RstStreamError(1 as Http2StreamId, 7)),
                () => Promise.resolve(okH2Response()),
            ],
            true,
        );
        const first = makeH2Client();
        try {
            const response = await bounded(first.client.fetch("https://example.com/h2"), "REFUSED_STREAM resend to resolve");
            expect(response.status).toBe(200);
            expect(fakePool.getConnection).toHaveBeenCalledTimes(2);
            expect(before.conns[0]).not.toBe(before.conns[1]);
        } finally {
            await first.client.close();
        }

        // AFTER headers (hook fired — the real stream fires it the moment the
        // response HEADERS are decoded): has_received_headers holds, the
        // failure surfaces with exactly one take.
        fakePool.getConnection.mockReset();
        fakePool.getConnection.mockImplementation(async () => {
            const conn = scriptedH2Conn("h2-post-headers", (req: Http2Request) => {
                req.onResponseHeaders?.();
                return Promise.reject(new RstStreamError(1 as Http2StreamId, 7));
            });
            return { protocol: "http2" as const, id: conn.id, conn, transport: unusedTransport(), reused: true };
        });
        const second = makeH2Client();
        try {
            await expect(bounded(second.client.fetch("https://example.com/h2"), "post-header refusal to surface")).rejects.toThrow(FetchError);
            expect(fakePool.getConnection).toHaveBeenCalledTimes(1);
            expect(second.resends).toHaveLength(0);
        } finally {
            await second.client.close();
        }
    });

    it("Http2PingTimeoutError before headers: resent (the refused-stream budget applies)", async () => {
        scriptPoolTakes(
            [() => Promise.reject(new Http2PingTimeoutError(5_000, 1_000)), () => Promise.resolve(okH2Response())],
            true,
        );
        const { client } = makeH2Client();
        try {
            const response = await bounded(client.fetch("https://example.com/h2"), "ping-timeout resend to resolve");
            expect(response.status).toBe(200);
            expect(fakePool.getConnection).toHaveBeenCalledTimes(2);
        } finally {
            await client.close();
        }
    });

    it("session dies mid-body AFTER headers (unwrapped transport error): NOT resent — one take", async () => {
        fakePool.getConnection.mockReset();
        fakePool.getConnection.mockImplementation(async () => {
            const conn = scriptedH2Conn("h2-mid-body", (req: Http2Request) => {
                req.onResponseHeaders?.();
                // The REAL error shape http2's fatal path passes through
                // un-wrapped: the transport's own typed error.
                return Promise.reject(new TransportError("remote closed before read delivered"));
            });
            return { protocol: "http2" as const, id: conn.id, conn, transport: unusedTransport(), reused: true };
        });
        const { client, resends } = makeH2Client();
        try {
            await expect(bounded(client.fetch("https://example.com/h2"), "mid-body transport death to surface")).rejects.toThrow(FetchError);
            expect(fakePool.getConnection).toHaveBeenCalledTimes(1);
            expect(resends).toHaveLength(0);
        } finally {
            await client.close();
        }
    });

    it("http2's own ConnectionClosedError before headers on a REUSED session: resent", async () => {
        scriptPoolTakes(
            [() => Promise.reject(new Http2ConnectionClosedError()), () => Promise.resolve(okH2Response())],
            true,
        );
        const { client, resends } = makeH2Client();
        try {
            const response = await bounded(client.fetch("https://example.com/h2"), "h2 closed-conn resend to resolve");
            expect(response.status).toBe(200);
            expect(fakePool.getConnection).toHaveBeenCalledTimes(2);
            expect(resends).toHaveLength(1);
            expect(resends[0]?.budgetClass).toBe("connection-error");
            expect(resends[0]?.reason).toBe("http2-connection-died");
            expect(resends[0]?.protocol).toBe("http2");
            expect(resends[0]?.errorKinds).toEqual(["ConnectionClosedError"]);
            expect(resends[0]?.connectionReused).toBe(true);
        } finally {
            await client.close();
        }
    });

    it("a 408 on a reused HTTP/2 stream is RETURNED (R5 excludes h2) — one take, no event", async () => {
        scriptPoolTakes([
            () =>
                Promise.resolve({
                    statusCode: 408,
                    headers: new DecodedHeadersImpl([]),
                    body: new Uint8Array(0),
                }),
        ], true);
        const { client, resends } = makeH2Client();
        try {
            const response = await bounded(client.fetch("https://example.com/h2"), "h2 408 to resolve");
            // HttpNetworkTransaction.cc:1634 — 408 retries for HTTP/1.1 only.
            expect(response.status).toBe(408);
            expect(fakePool.getConnection).toHaveBeenCalledTimes(1);
            expect(resends).toHaveLength(0);
        } finally {
            await client.close();
        }
    });

    it("a death after an interim 1xx (hook fired) on a reused session: NOT resent — one take, no event", async () => {
        // The wire test above proves the hook fires on a real 1xx HEADERS
        // block; here the failure that follows is the graceful-GOAWAY class —
        // an error that WOULD resend without the interim, so this pins the h2
        // half of "no informational response received" exactly.
        fakePool.getConnection.mockReset();
        fakePool.getConnection.mockImplementation(async () => {
            const conn = scriptedH2Conn("h2-after-1xx", (req: Http2Request) => {
                // The real stream fires the hook the moment the 1xx HEADERS
                // decodes (see the wire test); then the session dies before
                // the final HEADERS.
                req.onResponseHeaders?.();
                return Promise.reject(new GoawayReceivedError(1 as Http2StreamId, 0, new Uint8Array(0)));
            });
            return { protocol: "http2" as const, id: conn.id, conn, transport: unusedTransport(), reused: true };
        });
        const { client, resends } = makeH2Client();
        try {
            await expect(bounded(client.fetch("https://example.com/h2"), "death after 1xx to surface")).rejects.toThrow(FetchError);
            // NOT resent: one take, no resend event.
            expect(fakePool.getConnection).toHaveBeenCalledTimes(1);
            expect(resends).toHaveLength(0);
        } finally {
            await client.close();
        }
    });

    it("budget: three consecutive graceful GOAWAYs → exactly 2 resends, then the error surfaces", async () => {
        scriptPoolTakes([goawayNoError, goawayNoError, goawayNoError], false);
        const { client, resends } = makeH2Client();
        try {
            const err = await bounded(client.fetch("https://example.com/h2"), "budget exhaustion to surface").catch((e: unknown) => e);
            expect(err).toBeInstanceOf(FetchError);
            expect((err as FetchError).cause).toBeInstanceOf(GoawayReceivedError);
            // Attempt 1 + 2 resends, then the refused-stream budget (cap 2)
            // is exhausted and the third failure surfaces: 3 takes total.
            expect(fakePool.getConnection).toHaveBeenCalledTimes(3);
            expect(resends).toHaveLength(2);
            expect(resends.every((e) => e.budgetClass === "refused-stream")).toBe(true);
        } finally {
            await client.close();
        }
    });
});
