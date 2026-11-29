/**
 * Pool regression tests — silent TLS death while a connection sits idle.
 *
 * The TLS stream of an https entry can terminate WITHOUT any TCP-level close
 * on the raw dial (silent pump-failure rejection, silent close_notify): the
 * raw-transport close watcher never fires, so before the effective-transport
 * liveness fix the dead entry stayed pooled and the next request was handed a
 * connection whose TLS side was already dead. Chrome never reuses a socket it
 * knows is closed — the pool now checks the EFFECTIVE transport at handout
 * and watches its `close` event (the adapter emits one to complete its
 * terminal sequence, see tls-adapter.ts).
 *
 * Both tests run the REAL HTTP/1.1 layer over the REAL TLS adapter: only the
 * TCP dial and the TLS handshake are replaced by test doubles.
 */

import { beforeEach, describe, expect, it, vi } from "vitest";
import { vi as vitestVi } from "vitest";
import type { CryptoProvider, DnsResolver, Net } from "@browsercore/contracts";
import type { Http1Connection } from "@browsercore/http1";
import { createPool, type ConnectionPool } from "../src/pool.js";
import { parseUrl } from "../src/url.js";
import type { ParsedUrl } from "../src/types.js";
import { bounded, tick } from "./helpers/bounded.js";
import { ScriptedTls } from "./helpers/scripted-tls.js";
import { stubEvents } from "./helpers/test-platform.js";

const mockConnect = vitestVi.hoisted(() => vi.fn());
const mockConnectTls = vitestVi.hoisted(() => vi.fn());

vi.mock("@browsercore/transport", async (importOriginal) => {
    const actual = await importOriginal<typeof import("@browsercore/transport")>();
    return { ...actual, connect: (opts: unknown) => mockConnect(opts) };
});

vi.mock("@browsercore/tls", async (importOriginal) => {
    const actual = await importOriginal<typeof import("@browsercore/tls")>();
    return { ...actual, connectTls: (opts: unknown) => mockConnectTls(opts) };
});

const fakeNet = { connect: () => undefined } as unknown as Net;
const fakeDns = { lookup: () => undefined } as unknown as DnsResolver;
const stubCrypto = {} as unknown as CryptoProvider;

/** Scripted TLS connections handed out by the mocked handshake, per dial. */
const dials: ScriptedTls[] = [];

/** Probes for the RAW TCP dials below the scripted TLS connections, per dial. */
const rawDials: Array<{ closeCalls: number }> = [];

const target: ParsedUrl = parseUrl("https://pool-death.test/");

function setUpHandshake(): void {
    mockConnect.mockImplementation(() => {
        const raw: { closeCalls: number } = { closeCalls: 0 };
        rawDials.push(raw);
        return Promise.resolve({
            id: "raw-dial",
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
            close: () => {
                raw.closeCalls += 1;
                return Promise.resolve();
            },
        });
    });
    // Each handshake yields a FRESH scripted TLS connection so a test can
    // address the dead and the fresh dial separately. No alpnProtocol — the
    // dispatch defaults to the HTTP/1.1 branch, which is the branch under
    // test.
    mockConnectTls.mockImplementation(() => {
        const tls = new ScriptedTls();
        dials.push(tls);
        return Promise.resolve(tls);
    });
}

function buildPool(): ConnectionPool {
    return createPool(
        // Idle eviction disabled — these tests drive TLS death, not TTLs.
        // The crypto provider is required by the https dial but never touched:
        // the TLS handshake is the mocked seam above.
        { events: stubEvents(), net: fakeNet, dns: fakeDns, crypto: stubCrypto, idleTimeoutMs: 0 },
        () => undefined,
        {
            id: "default" as never,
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
            http2: { settings: {}, initialWindowSize: 65535, maxFrameSize: 16384, headerTableSize: 4096, weight: 16 },
            http1: { defaultHeaders: {}, headerOrder: [], connection: "keep-alive", acceptEncoding: "gzip" },
        },
    );
}

/** Assert `pooled` is the http/1.1 variant (the branch the fake handshake picks). */
function asHttp1(pooled: Awaited<ReturnType<ConnectionPool["getConnection"]>>): Http1Connection {
    expect(pooled.protocol).toBe("http1");
    if (pooled.protocol !== "http1") {
        throw new Error("expected the http1 pooled variant");
    }
    return pooled.conn;
}

/** Run one GET on the connection and resolve it with a scripted 200 response. */
async function roundTrip(conn: Http1Connection, tls: ScriptedTls, body: string): Promise<number> {
    const response = bounded(conn.request({
        method: "GET",
        url: "/",
        headers: new Map([["host", "pool-death.test"]]),
        body: { kind: "empty" },
    }), "pooled request");
    await tick();
    tls.resolveRead(new TextEncoder().encode(`HTTP/1.1 200 OK\r\ncontent-length: ${body.length}\r\n\r\n${body}`));
    const parsed = await response;
    return parsed.statusCode;
}

beforeEach(() => {
    mockConnect.mockReset();
    mockConnectTls.mockReset();
    dials.length = 0;
    rawDials.length = 0;
    setUpHandshake();
});

describe("pool — silent TLS death while idle", () => {
    it("the next take dials a fresh connection and the second request succeeds on it", async () => {
        const pool = buildPool();
        try {
            const first = await pool.getConnection(target, undefined);
            const firstConn = asHttp1(first);
            expect(dials).toHaveLength(1);
            expect(await roundTrip(firstConn, dials[0]!, "one")).toBe(200);
            pool.release(target, undefined, first);

            // The TLS stream dies SILENTLY while the entry sits idle: the
            // pump's read rejects and NOTHING is emitted by the TLS
            // connection. The adapter's terminal close is what the pool's
            // effective-transport watcher sees.
            dials[0]!.rejectRead(new Error("tls stream died silently"));
            await tick();

            // The take must NOT hand back the dead entry — it dials fresh.
            const second = await pool.getConnection(target, undefined);
            expect(dials).toHaveLength(2);
            const secondConn = asHttp1(second);
            expect(secondConn).not.toBe(firstConn);

            // And the fresh connection actually works.
            expect(await roundTrip(secondConn, dials[1]!, "two")).toBe(200);
        } finally {
            await pool.drain();
        }
    });

    it("never writes to the dead transport — the follow-up request goes to the fresh dial only", async () => {
        const pool = buildPool();
        try {
            const first = await pool.getConnection(target, undefined);
            const firstConn = asHttp1(first);
            expect(await roundTrip(firstConn, dials[0]!, "one")).toBe(200);
            pool.release(target, undefined, first);

            dials[0]!.rejectRead(new Error("tls stream died silently"));
            await tick();

            const secondConn = asHttp1(await pool.getConnection(target, undefined));
            expect(await roundTrip(secondConn, dials[1]!, "two")).toBe(200);

            // Request 1's bytes are the ONLY bytes the dead stream ever saw.
            expect(dials[0]!.writes).toHaveLength(1);
            expect(dials[1]!.writes).toHaveLength(1);
        } finally {
            await pool.drain();
        }
    });

    it("an effective transport already closed at take time — no close event, watcher never fired — is never handed out", async () => {
        const pool = buildPool();
        try {
            const first = await pool.getConnection(target, undefined);
            const firstConn = asHttp1(first);
            expect(await roundTrip(firstConn, dials[0]!, "one")).toBe(200);
            pool.release(target, undefined, first);

            // Death WITHOUT any event: the TLS state flips to closed
            // silently and the pump's outstanding read is left untouched —
            // no pump failure, no adapter close, so the pool's close watcher
            // never fires. At the next take the entry is still pooled and
            // its raw dial still looks open; ONLY the take-time liveness
            // check on the EFFECTIVE transport can see this death.
            dials[0]!.setState({ state: "closed", reason: { kind: "transport_closed" } });

            // The take must discard the dead entry and dial fresh.
            const second = await pool.getConnection(target, undefined);
            expect(dials).toHaveLength(2);
            const secondConn = asHttp1(second);
            expect(secondConn).not.toBe(firstConn);

            // The fresh connection works, and the dead stream never sees
            // another byte.
            expect(await roundTrip(secondConn, dials[1]!, "two")).toBe(200);
            expect(dials[0]!.writes).toHaveLength(1);
            expect(dials[1]!.writes).toHaveLength(1);
        } finally {
            await pool.drain();
        }
    });

    it("teardown force-closes the RAW dial, never the TLS adapter above it", async () => {
        // Teardown must close the connection's own raw transport (the abrupt
        // unblock), NOT the effective TLS adapter: adapter.close() runs a
        // graceful tls.close() (a close_notify exchange) instead of the
        // abrupt socket kill, and on this harness it would never reach the
        // raw dial at all. The raw dial's close counter + the TLS
        // connection's close counter distinguish the two paths exactly.
        const pool = buildPool();
        try {
            const first = await pool.getConnection(target, undefined);
            const firstConn = asHttp1(first);
            expect(await roundTrip(firstConn, dials[0]!, "one")).toBe(200);
            expect(rawDials[0]?.closeCalls).toBe(0);
            expect(dials[0]!.closeCalls).toBe(0);

            pool.teardown(target, undefined, first);
            await tick();

            // The RAW dial's close() ran exactly once — the force close.
            expect(rawDials[0]?.closeCalls).toBe(1);
            // The TLS connection was never gracefully closed by the teardown
            // (no adapter close, no close_notify path).
            expect(dials[0]!.closeCalls).toBe(0);
            // The completed request is still the only thing ever written.
            expect(dials[0]!.writes).toHaveLength(1);

            // The entry was evicted with the connection: the next take dials
            // fresh instead of being handed the force-closed connection.
            const second = await pool.getConnection(target, undefined);
            expect(dials).toHaveLength(2);
            expect(asHttp1(second)).not.toBe(firstConn);
        } finally {
            await pool.drain();
        }
    });
});
