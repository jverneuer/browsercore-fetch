/**
 * Trust-anchor plumbing tests (the anchor sources of the default verification).
 *
 * fetch's test platform uses a deterministic crypto provider that cannot run
 * a real TLS handshake, so these tests pin the PLUMBING precisely: the
 * @browsercore/tls handshake is mocked at the module seam (the same pattern
 * as dispatch.test.ts / pool-silent-tls-death.test.ts) and every test asserts
 * exactly what fetch hands to `connectTls`. What the tls layer DOES with the
 * anchors (chain building, signature chain, CA flags, validity) is tls's own
 * tested behaviour; the end-to-end proof with a REAL handshake lives in the
 * browsersmith composition root, whose tests run the real Node crypto
 * provider.
 *
 * Covered here: client → PoolOptions → establishConnection → connectTls on
 * BOTH dial paths (direct TCP and HTTP CONNECT proxy), the freeze/copy
 * semantics at createClient, the eager entry validation, the runtime root
 * store fallback for an anchor-less client, and plain http targets.
 */

import { beforeEach, describe, expect, it, vi } from "vitest";
import { EventEmitter } from "node:events";
import { runInNewContext } from "node:vm";
import type {
    ConnectOptions,
    CryptoProvider,
    DnsResolver,
    Net,
    ProxyConfig,
    Socket,
} from "@browsercore/contracts";
import type { Transport, TransportId, TransportState } from "@browsercore/transport";
import type {
    Http1Connection,
    Http1ConnectionId,
    Http1ConnectionState,
    HttpResponse,
} from "@browsercore/http1";
import type { BrowserProfile, ProfileId } from "@browsercore/profiles";
import { createClient, type FetchClient } from "../src/client.js";
import { establishConnection } from "../src/dispatch.js";
import { FetchConfigError } from "../src/errors.js";
import { h1Headers } from "./helpers/test-headers.js";
import { stubEvents } from "./helpers/test-platform.js";
import { ScriptedTls } from "./helpers/scripted-tls.js";

// ---------------------------------------------------------------------------
// Module mocks: everything below the TLS handshake is replaced. connectTls
// itself is the surface under test — dispatch builds its options object and
// calls it, and every assertion reads the recorded calls. The http1 and
// transport mocks keep the dial paths alive without real sockets or bytes.
// ---------------------------------------------------------------------------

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
// Fixtures
// ---------------------------------------------------------------------------

/**
 * Raw DER fixtures. The mocked handshake never parses them, so arbitrary
 * non-empty byte patterns stand in for real certificates; the tests assert
 * byte identity and copy semantics, not X.509 structure. The two anchors are
 * deliberately distinguishable so mix-ups fail loudly.
 */
const ROOT_DER = new Uint8Array([0x30, 0x82, 0x01, 0x0a, 0x02, 0x01]);
const OTHER_ROOT_DER = new Uint8Array([0x30, 0x82, 0x02, 0x0a, 0x05, 0x09]);

/** Adapters for the real dial path — transport.connect is mocked above, so `connect` is never invoked; the option shapes are what matters. */
const fakeNet: Net = { connect: () => ({}) as Socket };
const fakeDns: DnsResolver = { lookup: async () => [{ address: "127.0.0.1", family: 4 as const }] };
// The https dial requires a crypto provider (the pool guards on its
// presence), but the mocked handshake never touches it — the empty stub
// follows pool-silent-tls-death.test.ts.
const stubCrypto = {} as unknown as CryptoProvider;

/** Minimal always-open raw transport for the mocked TCP dial (pool lifecycle surface). */
class StubTransport extends EventEmitter implements Transport {
    public readonly id: TransportId;
    public closed = false;
    constructor(id = "t") {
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
        return new Promise(() => {});
    }
    public close(): Promise<void> {
        this.closed = true;
        this.emit("close", false);
        return Promise.resolve();
    }
}

/** An http/1.1 connection that answers every request with a canned 200. */
function fakeHttp1Conn(): Http1Connection {
    return {
        id: "h1-trust" as Http1ConnectionId,
        state: { state: "idle" } as Http1ConnectionState,
        async request(): Promise<HttpResponse> {
            return {
                statusCode: 200,
                statusText: "OK",
                headers: h1Headers([]),
                body: new TextEncoder().encode("ok"),
            };
        },
        async close(): Promise<void> {},
    } as Http1Connection;
}

/** Fresh dials for every test: raw TCP → StubTransport, TLS → ScriptedTls, http1 → canned 200. */
beforeEach(() => {
    mockConnect.mockReset();
    mockConnectTls.mockReset();
    mockConnectHttp1.mockReset();
    mockConnect.mockImplementation(() => Promise.resolve(new StubTransport()));
    mockConnectTls.mockImplementation(() => Promise.resolve(new ScriptedTls()));
    mockConnectHttp1.mockImplementation(() => Promise.resolve(fakeHttp1Conn()));
});

/** Build a client on the REAL dial path (no transportFactory seam). */
function makeClient(
    opts: {
        trustAnchors?: readonly Uint8Array[];
        proxy?: ProxyConfig;
        net?: Net;
        rootStore?: () => readonly Uint8Array[];
    } = {},
): FetchClient {
    return createClient({
        events: stubEvents(),
        // The proxied test overrides net with a RecordingNet so the dial
        // target is observable; every other test uses the plain stub (its
        // connect is never invoked — transport.connect is the mocked seam).
        net: opts.net ?? fakeNet,
        dns: fakeDns,
        crypto: stubCrypto,
        // Conditional spreads keep absent optionals ABSENT under
        // exactOptionalPropertyTypes — the same pattern the src uses.
        ...(opts.proxy === undefined ? {} : { proxy: opts.proxy }),
        ...(opts.trustAnchors === undefined ? {} : { trustAnchors: opts.trustAnchors }),
        ...(opts.rootStore === undefined ? {} : { platform: { trust: { rootStore: opts.rootStore } } }),
    });
}

/** The connectTls options object of the Nth (0-based) handshake. */
function tlsCallOptions(callIndex: number): Record<string, unknown> {
    const call = mockConnectTls.mock.calls[callIndex];
    if (call === undefined) {
        throw new Error(`expected ${callIndex + 1} connectTls call(s), saw ${mockConnectTls.mock.calls.length}`);
    }
    return call[0] as Record<string, unknown>;
}

/** Run one https request through a fresh client, resolving with its 200 response. */
async function fetchOnce(client: FetchClient, target = "https://origin.test/"): Promise<unknown> {
    try {
        return await client.fetch(target);
    } finally {
        await client.close();
    }
}

// ---------------------------------------------------------------------------
// Client-level plumbing — the direct https dial path
// ---------------------------------------------------------------------------

describe("trustAnchors — direct https dial path", () => {
    it("anchors reach connectTls as a frozen copy, byte-identical but not the caller's array", async () => {
        const callerAnchors: Uint8Array[] = [ROOT_DER];
        const client = makeClient({ trustAnchors: callerAnchors });
        await fetchOnce(client);
        expect(mockConnectTls).toHaveBeenCalledTimes(1);
        const received = tlsCallOptions(0)["trustAnchors"];
        expect(received).toBeDefined();
        const anchors = received as readonly Uint8Array[];
        // Same byte content...
        expect(anchors).toEqual([ROOT_DER]);
        // ...as a frozen copy: the array is neither the caller's array nor
        // the caller's buffer objects, and it cannot be grown/replaced later.
        expect(Object.isFrozen(anchors)).toBe(true);
        expect(anchors).not.toBe(callerAnchors);
        expect(anchors[0]).not.toBe(ROOT_DER);
    });

    it("absent anchors: the platform root store supplies them, the mode explicit", async () => {
        // The default is Chrome-style verification; with no explicit anchor
        // source the runtime store is the last source in the resolution order.
        const rootStore = vi.fn(() => [ROOT_DER]);
        const client = makeClient({ rootStore });
        const response = await fetchOnce(client);
        expect(response).toBeDefined();
        expect(mockConnectTls).toHaveBeenCalledTimes(1);
        const opts = tlsCallOptions(0);
        expect(opts["certificateVerification"]).toBe("chrome");
        const received = opts["trustAnchors"] as readonly Uint8Array[];
        expect(received).toEqual([ROOT_DER]);
        expect(Object.isFrozen(received)).toBe(true);
        expect(rootStore).toHaveBeenCalledTimes(1);
    });

    it("empty anchors array behaves exactly like absent (the store applies)", async () => {
        // Present-but-empty counts as "no anchors given": the next source in
        // the order — here the runtime store — applies instead of an explicit
        // empty store reaching tls.
        const rootStore = vi.fn(() => [ROOT_DER]);
        const client = makeClient({ trustAnchors: [], rootStore });
        await fetchOnce(client);
        expect(mockConnectTls).toHaveBeenCalledTimes(1);
        expect(tlsCallOptions(0)["trustAnchors"]).toEqual([ROOT_DER]);
        expect(rootStore).toHaveBeenCalledTimes(1);
    });

    it("absent anchors and no root store anywhere raises FetchConfigError at createClient", () => {
        // The default verifies, so a client with no anchor source cannot be
        // constructed — before any I/O, not on some later handshake.
        expect(() => makeClient()).toThrow(FetchConfigError);
        expect(mockConnectTls).not.toHaveBeenCalled();
    });

    it("mutating the caller's array and buffers after createClient changes nothing", async () => {
        const originalRoot = new Uint8Array([0x30, 0x01, 0x02]);
        const callerAnchors: Uint8Array[] = [originalRoot];
        const client = makeClient({ trustAnchors: callerAnchors });
        try {
            // Mutate EVERY surface the caller owns after the client froze its
            // copy: grow the array, replace the entry, corrupt the original
            // buffer's bytes in place.
            callerAnchors.push(OTHER_ROOT_DER);
            callerAnchors[0] = new Uint8Array([0xbb, 0xbb]);
            originalRoot[0] = 0xff;
            await client.fetch("https://origin.test/");
            const received = tlsCallOptions(0)["trustAnchors"] as readonly Uint8Array[];
            // What connectTls sees is still the creation-time snapshot.
            expect(received).toEqual([new Uint8Array([0x30, 0x01, 0x02])]);
            expect(received).toHaveLength(1);
        } finally {
            await client.close();
        }
    });

    it("two different origins through one client: BOTH handshakes receive the anchors", async () => {
        const client = makeClient({ trustAnchors: [ROOT_DER, OTHER_ROOT_DER] });
        try {
            await client.fetch("https://a.test/");
            await client.fetch("https://b.test/");
            expect(mockConnectTls).toHaveBeenCalledTimes(2);
            for (const callIndex of [0, 1]) {
                const received = tlsCallOptions(callIndex)["trustAnchors"] as readonly Uint8Array[];
                expect(received).toEqual([ROOT_DER, OTHER_ROOT_DER]);
                expect(Object.isFrozen(received)).toBe(true);
            }
        } finally {
            await client.close();
        }
    });
});

// ---------------------------------------------------------------------------
// Client-level plumbing — the proxied https dial path (TLS ends at the origin)
// ---------------------------------------------------------------------------

// The CONNECT-tunnel fixtures below mirror tests/proxy.test.ts: a callback
// FakeSocket drives the REAL @browsercore/proxy CONNECT handshake, and the
// RecordingNet proves the dial went to the proxy.
const PROXY_HTTP: ProxyConfig = { scheme: "http", host: "proxy.internal", port: 8080 };

function bytes(text: string): Uint8Array {
    return new TextEncoder().encode(text);
}

function text(data: Uint8Array): string {
    return new TextDecoder().decode(data);
}

/** Poll until `predicate` holds; fails the test after a generous budget. */
async function waitFor(predicate: () => boolean, what: string): Promise<void> {
    for (let attempt = 0; attempt < 500; attempt += 1) {
        if (predicate()) {
            return;
        }
        await new Promise((resolve) => setTimeout(resolve, 2));
    }
    throw new Error(`timed out waiting for: ${what}`);
}

/** Callback-based fake of the contracts Socket surface (drives the proxy dialer). */
class FakeSocket implements Socket {
    public readonly written: Uint8Array[] = [];
    public destroyed = false;

    private readonly listeners = new Map<string, Set<(...args: never[]) => void>>();
    private readonly onceListeners = new Map<string, Set<(...args: never[]) => void>>();

    public write(data: Uint8Array, cb?: (err?: Error | null) => void): boolean {
        this.written.push(data);
        cb?.(null);
        return true;
    }

    public end(): void {
        this.emitCustom("close", false);
    }

    public destroy(error?: Error): void {
        if (this.destroyed) {
            return;
        }
        this.destroyed = true;
        if (error !== undefined) {
            this.emitCustom("error", error);
        }
        this.emitCustom("close", true);
    }

    public once(event: string, listener: (...args: never[]) => void): void {
        const set = this.onceListeners.get(event) ?? new Set();
        set.add(listener);
        this.onceListeners.set(event, set);
    }

    public on(event: string, listener: (...args: never[]) => void): void {
        const set = this.listeners.get(event) ?? new Set();
        set.add(listener);
        this.listeners.set(event, set);
    }

    /** Test seam: deliver bytes as if they arrived from the network. */
    public pushData(chunk: Uint8Array): void {
        this.emitCustom("data", chunk);
    }

    /** Test seam: fire an arbitrary event at registered listeners. */
    public emitCustom(event: string, ...args: unknown[]): void {
        for (const listener of [...(this.onceListeners.get(event) ?? [])]) {
            listener(...(args as never[]));
        }
        for (const listener of [...(this.listeners.get(event) ?? [])]) {
            listener(...(args as never[]));
        }
    }
}

/** A Net adapter that records every dial and hands out scripted sockets. */
class RecordingNet implements Net {
    public readonly dials: Array<{ readonly host: string; readonly port: number }> = [];
    private dialCount = 0;

    public constructor(private readonly socket: () => FakeSocket) {}

    public connect(options: ConnectOptions): Socket {
        this.dialCount += 1;
        this.dials.push({ host: options.host, port: options.port });
        return this.socket();
    }

    public get calls(): number {
        return this.dialCount;
    }
}

describe("trustAnchors — proxied https dial path", () => {
    it("an https origin through an HTTP CONNECT proxy: the tunneled handshake receives the anchors", async () => {
        const socket = new FakeSocket();
        // The recording net adapter is injected into the CLIENT, so the proxy
        // dialer dials the PROXY through it while TLS still terminates at the
        // origin.
        const net = new RecordingNet(() => socket);
        const client = makeClient({ trustAnchors: [ROOT_DER], proxy: PROXY_HTTP, net });
        try {
            const pending = client.fetch("https://origin.test/");
            await waitFor(() => socket.written.length >= 1, "CONNECT request");
            // The tunnel targets the origin; the dial went to the proxy.
            expect(text(socket.written[0] ?? new Uint8Array())).toContain("CONNECT origin.test:443 HTTP/1.1");
            expect(net.dials).toEqual([{ host: "proxy.internal", port: 8080 }]);
            socket.pushData(bytes("HTTP/1.1 200 Connection established\r\n\r\n"));
            await pending;

            expect(mockConnectTls).toHaveBeenCalledTimes(1);
            const opts = tlsCallOptions(0);
            // TLS terminates at the ORIGIN (serverName), and the origin's
            // chain is verified against the same client-level anchors as on
            // the direct path.
            expect(opts["serverName"]).toBe("origin.test");
            expect(opts["trustAnchors"]).toEqual([ROOT_DER]);
            expect(Object.isFrozen(opts["trustAnchors"])).toBe(true);
        } finally {
            await client.close();
        }
    });
});

// ---------------------------------------------------------------------------
// Plain http targets — TLS never applies, anchors are irrelevant
// ---------------------------------------------------------------------------

describe("trustAnchors — plain http targets", () => {
    it("an http:// target dials raw TCP + plaintext http/1.1; connectTls is never called", async () => {
        const client = makeClient({ trustAnchors: [ROOT_DER] });
        const response = (await fetchOnce(client, "http://origin.test/")) as { status: number };
        expect(response.status).toBe(200);
        expect(mockConnect).toHaveBeenCalledTimes(1); // raw TCP dial
        expect(mockConnectTls).not.toHaveBeenCalled(); // no TLS at all
        expect(mockConnectHttp1).toHaveBeenCalledTimes(1); // plaintext http/1.1
    });
});

// ---------------------------------------------------------------------------
// createClient validation — typed FetchConfigError, eager (before any request)
// ---------------------------------------------------------------------------

describe("trustAnchors — createClient validation", () => {
    it("an empty DER buffer inside the array raises FetchConfigError at createClient", () => {
        expect(() => makeClient({ trustAnchors: [ROOT_DER, new Uint8Array(0)] })).toThrow(FetchConfigError);
        // The typed surface: kind discriminant + the offending entry's index.
        try {
            makeClient({ trustAnchors: [new Uint8Array(0)] });
            expect.unreachable("createClient should have thrown");
        } catch (err) {
            expect(err).toBeInstanceOf(FetchConfigError);
            expect((err as FetchConfigError).kind).toBe("FetchConfigError");
            expect((err as FetchConfigError).details["index"]).toBe(0);
            expect((err as FetchConfigError).message).toContain("trustAnchors[0]");
        }
    });

    it("a non-Uint8Array entry raises FetchConfigError at createClient (defensive boundary check)", () => {
        // The type says Uint8Array, but options arrive from callers — a
        // runtime-wrong entry fails at construction, not on a handshake.
        const malformed = ["not-bytes"] as unknown as readonly Uint8Array[];
        expect(() => makeClient({ trustAnchors: malformed })).toThrow(FetchConfigError);
        try {
            makeClient({ trustAnchors: malformed });
            expect.unreachable("createClient should have thrown");
        } catch (err) {
            expect(err).toBeInstanceOf(FetchConfigError);
            expect((err as FetchConfigError).details["index"]).toBe(0);
            expect((err as FetchConfigError).message).toContain("must be a Uint8Array");
        }
    });

    it("a cross-realm Uint8Array is ACCEPTED (structural check, not instanceof)", async () => {
        // A Uint8Array built in another VM realm fails `instanceof` against
        // this realm's constructor — the boundary check must be structural,
        // or a sandboxed bundle's VALID DER anchor would be misrejected.
        const crossRealm = runInNewContext("new Uint8Array([0x30, 0x82, 0x01, 0x0a])") as Uint8Array;
        expect(crossRealm).not.toBeInstanceOf(Uint8Array); // the realm gap is real
        const client = makeClient({ trustAnchors: [crossRealm] });
        await fetchOnce(client);
        const received = tlsCallOptions(0)["trustAnchors"] as readonly Uint8Array[];
        // What connectTls receives is a frozen copy of THIS realm's plain
        // Uint8Array with identical bytes.
        expect(received).toEqual([new Uint8Array([0x30, 0x82, 0x01, 0x0a])]);
        expect(received[0]).toBeInstanceOf(Uint8Array);
        expect(Object.isFrozen(received)).toBe(true);
    });

    it("a Uint16Array entry is rejected with the typed error (a PEM mis-decode, not DER)", () => {
        // Two-byte elements: almost certainly a caller that decoded PEM into
        // the wrong width — reject at the boundary with the typed error.
        const wrongWidth = new Uint16Array([0x8230, 0x0a01]) as unknown as Uint8Array;
        expect(() => makeClient({ trustAnchors: [wrongWidth] })).toThrow(FetchConfigError);
        try {
            makeClient({ trustAnchors: [wrongWidth] });
            expect.unreachable("createClient should have thrown");
        } catch (err) {
            expect((err as FetchConfigError).details["index"]).toBe(0);
        }
    });

    it("a DataView entry is rejected with the typed error (no element size)", () => {
        // ArrayBuffer.isView(dataView) is true but BYTES_PER_ELEMENT is
        // undefined — a view over bytes is not byte-array DER.
        const view = new DataView(new ArrayBuffer(4)) as unknown as Uint8Array;
        expect(() => makeClient({ trustAnchors: [view] })).toThrow(FetchConfigError);
    });
});

// ---------------------------------------------------------------------------
// establishConnection — the connectTls spread arms, unit-pinned
// ---------------------------------------------------------------------------

/** Minimal profile for direct establishConnection calls (ALPN-less → http1 branch). */
function fakeProfile(): BrowserProfile {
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
        http2: { settings: {}, initialWindowSize: 65535, maxFrameSize: 16384, headerTableSize: 4096, weight: 16 },
        http1: { defaultHeaders: {}, headerOrder: [], connection: "keep-alive", acceptEncoding: "gzip" },
    };
}

describe("establishConnection — trustAnchors spread", () => {
    it("spreads non-empty anchors through to connectTls", async () => {
        await establishConnection(
            { id: "t" } as Transport,
            fakeProfile(),
            "origin.test",
            stubEvents(),
            stubCrypto,
            undefined,
            [ROOT_DER],
        );
        expect(mockConnectTls).toHaveBeenCalledTimes(1);
        expect(tlsCallOptions(0)["trustAnchors"]).toEqual([ROOT_DER]);
    });

    it("omits the key for an empty array (absent, not undefined — the tls layer keeps today's shape)", async () => {
        await establishConnection(
            { id: "t" } as Transport,
            fakeProfile(),
            "origin.test",
            stubEvents(),
            stubCrypto,
            undefined,
            [],
        );
        expect(mockConnectTls).toHaveBeenCalledTimes(1);
        expect("trustAnchors" in tlsCallOptions(0)).toBe(false);
    });

    it("omits the key when no anchors are given (direct callers keep the historical shape)", async () => {
        await establishConnection(
            { id: "t" } as Transport,
            fakeProfile(),
            "origin.test",
            stubEvents(),
            stubCrypto,
            undefined,
        );
        expect(mockConnectTls).toHaveBeenCalledTimes(1);
        expect("trustAnchors" in tlsCallOptions(0)).toBe(false);
    });
});
