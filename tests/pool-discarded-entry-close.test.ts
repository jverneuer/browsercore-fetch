/**
 * A discarded pool entry's connection is CLOSED (#103) — pool-level tests
 * over the mocked dial path (fake raw transport + fake TLS connection + fake
 * HTTP/1.1 connection under the REAL establishConnection and the REAL TLS
 * adapter — the bug2-adapter-fallback seams).
 *
 * discardDeadEntry's guarded body closes the discarded protocol connection.
 * These tests drive BOTH triggers through the body and pin its effect:
 *
 * 1. The close-watcher trigger, on the path the close uniquely fixes: the
 *    effective transport (the TLS adapter) dies while the raw transport
 *    stays open — a TLS-layer close with no TCP-level close. The discard
 *    must close the protocol connection: the close cascades adapter →
 *    TLS connection → raw transport, so the raw transport ends closed and
 *    the HTTP/1.1 connection was closed with the client_close reason.
 * 2. The take-path trigger: an entry whose TLS stream is already dead at
 *    getConnection time (state closed, close event not yet emitted) is
 *    discarded and closed within the same take, before the fresh dial.
 * 3. The identity guard: a late close trigger from a REPLACED connection is
 *    a no-op — the newer entry stays pooled, is handed out again, and no
 *    fresh dial happens.
 *
 * The guarded body runs fire-and-forget on purpose, so every observation
 * drains the event loop (bounded setImmediate turns — no wall-clock waits)
 * until the cascade settles.
 */

import { describe, expect, it, vi, beforeEach } from "vitest";
import { EventEmitter } from "node:events";
import type { Net, DnsResolver } from "@browsercore/contracts";
import type { Transport, TransportId, TransportState, CloseReason } from "@browsercore/transport";
import type { BrowserProfile, ProfileId } from "@browsercore/profiles";
import { TLS_1_3, type TlsSessionId, type TlsState } from "@browsercore/tls";
import type { Http1Connection, Http1ConnectionId, Http1ConnectionState } from "@browsercore/http1";
import { createPool, type ConnectionPool } from "../src/pool.js";
import { parseUrl } from "../src/url.js";
import type { ParsedUrl } from "../src/types.js";
import { stubEvents } from "./helpers/test-platform.js";

const mockConnect = vi.hoisted(() => vi.fn());
const mockConnectTls = vi.hoisted(() => vi.fn());
const mockConnectHttp1 = vi.hoisted(() => vi.fn());

vi.mock("@browsercore/transport", async (importOriginal) => {
    const actual = await importOriginal<typeof import("@browsercore/transport")>();
    return { ...actual, connect: (opts: unknown) => mockConnect(opts) };
});
vi.mock("@browsercore/tls", async (importOriginal) => {
    const actual = await importOriginal<typeof import("@browsercore/tls")>();
    return { ...actual, connectTls: (opts: unknown) => mockConnectTls(opts) };
});
vi.mock("@browsercore/http1", async (importOriginal) => {
    const actual = await importOriginal<typeof import("@browsercore/http1")>();
    return { ...actual, connectHttp1: (opts: unknown) => mockConnectHttp1(opts) };
});

// ---------------------------------------------------------------------------
// Fakes.
// ---------------------------------------------------------------------------

/** Raw TCP transport stand-in: openable, closable, killable from the peer side. */
class StubTransport extends EventEmitter implements Transport {
    public readonly id: TransportId;
    public closed = false;
    constructor(id: string) {
        super();
        this.id = id as TransportId;
    }
    public get state(): TransportState {
        return this.closed ? { state: "closed", reason: { kind: "client_close" } } : { state: "open" };
    }
    public write(): Promise<void> {
        return Promise.resolve();
    }
    public read(): Promise<Uint8Array> {
        // No bytes flow in these tests; nothing reads.
        return new Promise(() => {});
    }
    public close(): Promise<void> {
        this.closed = true;
        this.emit("close", false);
        return Promise.resolve();
    }
}

/**
 * Fake TLS connection whose close() mirrors the real connection's contract:
 * closing tears down the raw transport it was established over. The real
 * TLS adapter (built by establishConnection) consumes this shape; tests
 * simulate a TLS-layer death by flipping `state` and emitting "close" with
 * the raw transport left untouched.
 */
class FakeTlsConnection extends EventEmitter {
    public readonly id = "tls-fake";
    public readonly alpnProtocol = "http/1.1";
    public readonly write = vi.fn<() => Promise<void>>().mockResolvedValue(undefined);
    public readonly read = vi.fn<() => Promise<{ payload: Uint8Array }>>().mockResolvedValue({ payload: new Uint8Array() });
    public readonly close = vi.fn<() => Promise<void>>(async () => {
        this.state = { state: "closed", reason: { kind: "close_notify" } };
        await this.rawTransport.close();
    });
    private tlsState: TlsState = {
        state: "open",
        sessionId: "tls-fake-session" as TlsSessionId,
        protocolVersion: TLS_1_3,
        cipherSuite: "TLS_AES_128_GCM_SHA256",
    };
    public constructor(public readonly rawTransport: StubTransport) {
        super();
    }
    public get state(): TlsState {
        return this.tlsState;
    }
    public set state(next: TlsState) {
        this.tlsState = next;
    }
}

/** The shape of the fake HTTP/1.1 connection the tests observe. */
interface FakeHttp1Connection extends Http1Connection {
    readonly closeCalls: ReadonlyArray<CloseReason | undefined>;
}

/**
 * Fake HTTP/1.1 connection whose close() mirrors the real connection's
 * contract: closing closes the transport the connection speaks on — here the
 * real TLS adapter, which cascades into the fake TLS connection and from
 * there into the raw transport.
 */
function createFakeHttp1Connection(transport: Transport): FakeHttp1Connection {
    const closeCalls: (CloseReason | undefined)[] = [];
    const conn = {
        id: "h1-fake" as Http1ConnectionId,
        state: { state: "idle" } as Http1ConnectionState,
        request: vi.fn(),
        close: vi.fn(async (reason?: CloseReason): Promise<void> => {
            closeCalls.push(reason);
            await transport.close();
        }),
    };
    return Object.assign(conn, { closeCalls }) as unknown as FakeHttp1Connection;
}

/** A TLS 1.3-capable fallback profile (the real dial path validates it). */
function fallbackProfile(): BrowserProfile {
    return {
        id: "default" as ProfileId,
        name: "default",
        version: "0.0.0",
        tls: {
            cipherSuites: ["TLS_AES_128_GCM_SHA256"],
            extensionOrder: [],
            supportedVersions: ["TLS 1.3"],
            keyShareGroups: ["x25519"],
            signatureAlgorithms: ["ecdsa_secp256r1_sha256"],
            grease: false,
        },
        http2: {
            settings: {},
            initialWindowSize: 65535,
            maxFrameSize: 16384,
            headerTableSize: 4096,
            weight: 16,
        },
        http1: {
            defaultHeaders: {},
            headerOrder: [],
            connection: "keep-alive",
            acceptEncoding: "gzip",
        },
    };
}

const lookupProfile = (_id: ProfileId): BrowserProfile | undefined => undefined;

const fakeNet = { connect: () => undefined } as unknown as Net;
const fakeDns = { lookup: () => undefined } as unknown as DnsResolver;

function url(s: string): ParsedUrl {
    return parseUrl(s);
}

/** Everything one dial produced, in call order. */
interface Dial {
    readonly rawTransport: StubTransport;
    readonly tls: FakeTlsConnection;
    /** Set once connectHttp1 runs (after connectTls, before getConnection returns). */
    http1: FakeHttp1Connection | undefined;
}

/** Drain the event loop (bounded setImmediate turns — no wall-clock waits). */
async function drain(): Promise<void> {
    const MAX_DRAIN_TURNS = 200;
    for (let turn = 0; turn < MAX_DRAIN_TURNS; turn += 1) {
        await new Promise<void>((resolve) => {
            setImmediate(resolve);
        });
    }
}

/** Drain until the predicate holds; when it never does, the caller's assertion fails. */
async function drainUntil(predicate: () => boolean): Promise<void> {
    const MAX_DRAIN_TURNS = 200;
    for (let turn = 0; turn < MAX_DRAIN_TURNS; turn += 1) {
        if (predicate()) {
            return;
        }
        await new Promise<void>((resolve) => {
            setImmediate(resolve);
        });
    }
}

/**
 * A pool on the mocked dial path. Idle eviction is disabled so timers stay
 * out of every scenario. Each getConnection dials one raw transport + one
 * fake TLS connection + one fake HTTP/1.1 connection (the REAL
 * establishConnection and REAL TLS adapter wire them together, in that
 * order).
 */
function makePool(): { pool: ConnectionPool; dials: Dial[]; dialCount: () => number } {
    const dials: Dial[] = [];
    mockConnect.mockImplementation(() => {
        const rawTransport = new StubTransport(`raw-${dials.length + 1}`);
        const tls = new FakeTlsConnection(rawTransport);
        dials.push({ rawTransport, tls, http1: undefined });
        return Promise.resolve(rawTransport);
    });
    mockConnectTls.mockImplementation((options: { transport: Transport }) => {
        const current = dials[dials.length - 1];
        if (current === undefined || options.transport !== current.rawTransport) {
            throw new Error("connectTls must run right after its dial, over the dialed raw transport");
        }
        return Promise.resolve(current.tls);
    });
    mockConnectHttp1.mockImplementation((options: { transport: Transport }) => {
        const current = dials[dials.length - 1];
        if (current === undefined) {
            throw new Error("connectHttp1 must run after connectTls");
        }
        current.http1 = createFakeHttp1Connection(options.transport);
        return Promise.resolve(current.http1);
    });
    const pool = createPool(
        {
            events: stubEvents(),
            net: fakeNet,
            dns: fakeDns,
            crypto: {} as never,
            idleTimeoutMs: 0,
        },
        lookupProfile,
        fallbackProfile(),
    );
    return { pool, dials, dialCount: () => dials.length };
}

beforeEach(() => {
    mockConnect.mockReset();
    mockConnectTls.mockReset();
    mockConnectHttp1.mockReset();
});

describe("discarded pool entries close their connection (#103)", () => {
    it("the close-watcher trigger closes the discarded connection — adapter dead, raw transport ends closed", async () => {
        const { pool, dials } = makePool();
        try {
            const pooled = await pool.getConnection(url("https://example.com/"), undefined);
            expect(pooled.protocol).toBe("http1");
            pool.release(url("https://example.com/"), undefined, pooled);
            const dial = dials[0];
            if (dial === undefined || dial.http1 === undefined) {
                throw new Error("the first dial is incomplete");
            }
            // The TLS layer dies with NO TCP-level close: the raw transport
            // stays open while the effective transport (the TLS adapter) dies.
            // The real adapter forwards the TLS close to the pool's watcher.
            dial.tls.state = { state: "closed", reason: { kind: "close_notify" } };
            expect(() => {
                dial.tls.emit("close", { kind: "close_notify" });
            }).not.toThrow();
            // The guarded discard body closes the protocol connection
            // fire-and-forget; drain until the cascade settles (or the bound
            // proves it never will — the failed assertion below is the point).
            await drainUntil(() => dial.rawTransport.closed);
            expect(dial.http1.closeCalls).toEqual([{ kind: "client_close" }]);
            expect(dial.tls.close.mock.calls.length).toBeGreaterThanOrEqual(1);
            expect(dial.rawTransport.closed).toBe(true);
        } finally {
            await pool.drain();
        }
    });

    it("a late close from a replaced connection never closes the replacement (identity guard)", async () => {
        const { pool, dials, dialCount } = makePool();
        try {
            const first = await pool.getConnection(url("https://example.com/"), undefined);
            pool.release(url("https://example.com/"), undefined, first);
            const firstDial = dials[0];
            if (firstDial === undefined) {
                throw new Error("the first dial is missing");
            }
            firstDial.tls.state = { state: "closed", reason: { kind: "close_notify" } };
            firstDial.tls.emit("close", { kind: "close_notify" });
            await drainUntil(() => firstDial.rawTransport.closed);

            // The key is re-established: a second, healthy entry.
            const second = await pool.getConnection(url("https://example.com/"), undefined);
            expect(dialCount()).toBe(2);
            pool.release(url("https://example.com/"), undefined, second);

            // A STALE close trigger from the replaced connection's raw
            // transport arrives after the replacement took the key.
            firstDial.rawTransport.emit("close", false);
            await drain();

            // The replacement survives: still pooled, handed out again, and
            // no fresh dial happened behind its back.
            const again = await pool.getConnection(url("https://example.com/"), undefined);
            expect(dialCount(), "a stale trigger must not dial a fresh connection").toBe(2);
            expect(again).toBe(second);
        } finally {
            await pool.drain();
        }
    });

    it("the take-path trigger discards and closes a dead-at-handout entry inside the same take", async () => {
        const { pool, dials, dialCount } = makePool();
        try {
            const first = await pool.getConnection(url("https://example.com/"), undefined);
            pool.release(url("https://example.com/"), undefined, first);
            const firstDial = dials[0];
            if (firstDial === undefined || firstDial.http1 === undefined) {
                throw new Error("the first dial is incomplete");
            }
            // Dead at handout WITHOUT any close event: only the TLS state
            // flipped (the close report is still in flight). The take must
            // see the dead effective transport, discard the entry, close the
            // discarded connection, and dial fresh — all within the take.
            firstDial.tls.state = { state: "closed", reason: { kind: "close_notify" } };
            const second = await pool.getConnection(url("https://example.com/"), undefined);
            expect(dialCount()).toBe(2);
            expect(second).not.toBe(first);
            expect(second.rawTransport).toBe(dials[1]?.rawTransport);
            await drainUntil(() => firstDial.rawTransport.closed);
            expect(firstDial.http1.closeCalls).toContainEqual({ kind: "client_close" });
            expect(firstDial.rawTransport.closed).toBe(true);
        } finally {
            await pool.drain();
        }
    });
});
