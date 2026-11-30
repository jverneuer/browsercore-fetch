/**
 * TLS policy pass-through tests (`FetchClientOptions.tls` — the
 * @browsercore/tls certificate-verification option surface, #95).
 *
 * fetch's test platform uses a deterministic crypto provider that cannot run
 * a real TLS handshake, so — exactly like trust-anchors.test.ts — these tests
 * pin the PLUMBING: the @browsercore/tls handshake is mocked at the module
 * seam and every assertion reads the options object fetch hands to
 * `connectTls`. What tls DOES with a policy (mode dispatch, path building,
 * sub-policy flags) is tls's own tested behaviour.
 *
 * Pinned here:
 * - absent `tls` → an explicit `certificateVerification: "chrome"` over the
 *   runtime root store when one is present (resolved at most once), and
 *   `FetchConfigError` at createClient when no anchor source exists anywhere;
 * - `certificateVerification: "none"` reaches `connectTls` unchanged, with no
 *   anchor key fabricated;
 * - `"chrome"`/`"custom"` + explicit anchors (either tls anchor field) reach
 *   `connectTls` as frozen copies, and an available platform store is NOT
 *   consulted;
 * - `"chrome"`/`"custom"` + no anchor anywhere → the runtime root store
 *   (`platform.trust.rootStore`) supplies the anchors, resolved at most once
 *   per client;
 * - a verifying mode with no anchor source anywhere → `FetchConfigError` at
 *   createClient, before any I/O;
 * - a key outside the policy surface — in particular a fingerprint-owning
 *   one — raises `FetchConfigError` naming the key;
 * - the policy survives redirects, stale-connection resends and the proxied
 *   dial path (every fresh dial carries the same options);
 * - conflicting options WITHIN the tls surface are threaded verbatim (fetch
 *   adds no opinion; tls owns that typed error).
 */

import { beforeEach, describe, expect, it, vi } from "vitest";
import { EventEmitter } from "node:events";
import type {
    ConnectOptions,
    CryptoProvider,
    DnsResolver,
    EventProvider,
    Net,
    Platform,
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
import { ConnectionClosedError } from "@browsercore/http1";
import { TLS_1_3 } from "@browsercore/tls";
import type { BrowserProfile, ProfileId } from "@browsercore/profiles";
import { createClient, type FetchClient, type TlsPolicy } from "../src/index.js";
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
 * byte identity and copy semantics, not X.509 structure. Every fixture is
 * distinguishable so mix-ups fail loudly.
 */
const ROOT_DER = new Uint8Array([0x30, 0x82, 0x01, 0x0a, 0x02, 0x01]);
const OTHER_ROOT_DER = new Uint8Array([0x30, 0x82, 0x02, 0x0a, 0x05, 0x09]);
const POLICY_DER = new Uint8Array([0x30, 0x82, 0x03, 0x0a, 0x07, 0x0d]);
const STORE_DER_A = new Uint8Array([0x30, 0x82, 0x04, 0x0a, 0x09, 0x11]);
const STORE_DER_B = new Uint8Array([0x30, 0x82, 0x05, 0x0a, 0x0b, 0x13]);

/** Adapters for the real dial path — transport.connect is mocked above. */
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

/**
 * An http/1.1 connection answering each request from a scripted list; once
 * the script is exhausted the connection behaves like a server-closed
 * keep-alive peer (typed ConnectionClosedError, zero bytes received) — the
 * reuse-race death the resend rule keys on.
 */
function scriptedHttp1Conn(responses: readonly HttpResponse[]): Http1Connection {
    let call = 0;
    return {
        id: "h1-tls-policy" as Http1ConnectionId,
        state: { state: "idle" } as Http1ConnectionState,
        request(): Promise<HttpResponse> {
            const response = responses[call];
            call += 1;
            if (response === undefined) {
                return Promise.reject(new ConnectionClosedError(0));
            }
            return Promise.resolve(response);
        },
        async close(): Promise<void> {},
    } as Http1Connection;
}

const OK_RESPONSE: HttpResponse = {
    statusCode: 200,
    statusText: "OK",
    headers: h1Headers([]),
    body: new TextEncoder().encode("ok"),
};
const REDIRECT_RESPONSE: HttpResponse = {
    statusCode: 302,
    statusText: "Found",
    headers: h1Headers([["location", "https://b.test/next"]]),
    body: new TextEncoder().encode(""),
};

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

/** Fresh dials for every test: raw TCP → StubTransport, TLS → ScriptedTls. */
beforeEach(() => {
    mockConnect.mockReset();
    mockConnectTls.mockReset();
    mockConnectHttp1.mockReset();
    mockConnect.mockImplementation(() => Promise.resolve(new StubTransport()));
    mockConnectTls.mockImplementation(() => Promise.resolve(new ScriptedTls()));
    mockConnectHttp1.mockImplementation(() => Promise.resolve(scriptedHttp1Conn([OK_RESPONSE])));
});

/** The connectTls options object of the Nth (0-based) handshake. */
function tlsCallOptions(callIndex: number): Record<string, unknown> {
    const call = mockConnectTls.mock.calls[callIndex];
    if (call === undefined) {
        throw new Error(`expected ${callIndex + 1} connectTls call(s), saw ${mockConnectTls.mock.calls.length}`);
    }
    return call[0] as Record<string, unknown>;
}

interface ClientOptions {
    readonly tls?: TlsPolicy;
    readonly trustAnchors?: readonly Uint8Array[];
    /** A platform whose trust bundle exposes this `rootStore` when provided. */
    readonly rootStore?: () => readonly Uint8Array[];
    /** Overrides the default stub net adapter (used by the proxied-dial test). */
    readonly net?: Net;
    /** Adds a proxy (used by the proxied-dial test). */
    readonly proxy?: ProxyConfig;
}

/** Build a client on the REAL dial path (no transportFactory seam). */
function makeClient(opts: ClientOptions = {}): { client: FetchClient; events: EventProvider } {
    const events = stubEvents();
    const client = createClient({
        events,
        net: opts.net ?? fakeNet,
        dns: fakeDns,
        crypto: stubCrypto,
        ...(opts.rootStore !== undefined
            ? { platform: { trust: { rootStore: opts.rootStore } } satisfies Partial<Platform> }
            : {}),
        ...(opts.proxy === undefined ? {} : { proxy: opts.proxy }),
        ...(opts.trustAnchors === undefined ? {} : { trustAnchors: opts.trustAnchors }),
        ...(opts.tls === undefined ? {} : { tls: opts.tls }),
    });
    return { client, events };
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
// Absent tls — the chrome default over the runtime store
// ---------------------------------------------------------------------------

describe("tls policy — absent option resolves to the explicit chrome default", () => {
    it("an available platform trust bundle supplies the anchors and the mode is explicit", async () => {
        const rootStore = vi.fn(() => [STORE_DER_A]);
        const { client, events } = makeClient({ rootStore });
        await fetchOnce(client);
        expect(mockConnectTls).toHaveBeenCalledTimes(1);
        const transport = await mockConnect.mock.results[0]?.value;
        const opts = tlsCallOptions(0);
        // Exact key set AND insertion order: the pre-policy keys plus the
        // resolved mode and its store-derived anchors, nothing else.
        expect(Object.keys(opts)).toEqual([
            "transport",
            "serverName",
            "profile",
            "alpnProtocols",
            "events",
            "crypto",
            "certificateVerification",
            "trustAnchors",
        ]);
        expect(opts["transport"]).toBe(transport);
        expect(opts["serverName"]).toBe("origin.test");
        expect(opts["profile"]).toEqual({
            // The translated built-in fallback profile (no per-request
            // profile is configured on this client).
            cipherSuites: [
                "TLS_AES_128_GCM_SHA256",
                "TLS_AES_256_GCM_SHA384",
                "TLS_CHACHA20_POLY1305_SHA256",
            ],
            keyShareGroups: ["x25519", "secp256r1"],
            signatureAlgorithms: [
                "ecdsa_secp256r1_sha256",
                "rsa_pss_rsae_sha256",
                "rsa_pkcs1_sha256",
            ],
            supportedVersions: [TLS_1_3],
            extensionOrder: [0, 10, 11, 13, 16, 23, 27, 35, 43, 45, 51, 65281],
            grease: false,
            serverName: "origin.test",
            alpnProtocols: ["h2", "http/1.1"],
        });
        expect(opts["alpnProtocols"]).toEqual(["h2", "http/1.1"]);
        expect(opts["events"]).toBe(events);
        expect(opts["crypto"]).toBe(stubCrypto);
        expect(opts["certificateVerification"]).toBe("chrome");
        const received = opts["trustAnchors"] as readonly Uint8Array[];
        expect(received).toEqual([STORE_DER_A]);
        expect(Object.isFrozen(received)).toBe(true);
        expect(rootStore).toHaveBeenCalledTimes(1);
    });

    it("the platform trust bundle is consulted WITHOUT a tls option too (the default verifies)", async () => {
        // The default is Chrome-style verification: an available runtime
        // store is the last anchor source, whether or not `tls` was passed.
        const rootStore = vi.fn(() => [STORE_DER_A]);
        const { client } = makeClient({ rootStore });
        await fetchOnce(client);
        expect(mockConnectTls).toHaveBeenCalledTimes(1);
        expect(rootStore).toHaveBeenCalledTimes(1);
        const opts = tlsCallOptions(0);
        expect(opts["certificateVerification"]).toBe("chrome");
        expect(opts["trustAnchors"]).toEqual([STORE_DER_A]);
        expect("certificatePolicy" in opts).toBe(false);
    });

    it("absent tls with no anchor source anywhere raises FetchConfigError at createClient", () => {
        // No tls option, no client anchors, no platform store: the default
        // cannot verify, so construction fails before any I/O.
        expect(() => makeClient()).toThrow(FetchConfigError);
        expect(mockConnectTls).not.toHaveBeenCalled();
    });

    it("the client-level trustAnchors option threads under the explicit chrome mode", async () => {
        const rootStore = vi.fn(() => [STORE_DER_A]);
        const { client } = makeClient({ trustAnchors: [ROOT_DER], rootStore });
        await fetchOnce(client);
        const opts = tlsCallOptions(0);
        expect(opts["certificateVerification"]).toBe("chrome");
        expect(opts["trustAnchors"]).toEqual([ROOT_DER]);
        expect("certificatePolicy" in opts).toBe(false);
        // Explicit anchors win: the store stays untouched.
        expect(rootStore).not.toHaveBeenCalled();
    });
});

// ---------------------------------------------------------------------------
// Pass-through
// ---------------------------------------------------------------------------

describe("tls policy — pass-through to connectTls", () => {
    it("certificateVerification 'none' reaches connectTls unchanged; no store is resolved", async () => {
        const rootStore = vi.fn(() => [STORE_DER_A]);
        const { client } = makeClient({ tls: { certificateVerification: "none" }, rootStore });
        await fetchOnce(client);
        const opts = tlsCallOptions(0);
        expect(opts["certificateVerification"]).toBe("none");
        // "none" needs no anchors: the platform store stays untouched and no
        // anchor key is fabricated (resolving the store for a mode that
        // ignores anchors would hand tls a contradiction).
        expect(rootStore).not.toHaveBeenCalled();
        expect("trustAnchors" in opts).toBe(false);
        expect("certificatePolicy" in opts).toBe(false);
    });

    it("chrome with explicit tls.trustAnchors: the anchors reach connectTls frozen and the platform store is ignored", async () => {
        const rootStore = vi.fn(() => [STORE_DER_A, STORE_DER_B]);
        const { client } = makeClient({
            tls: { certificateVerification: "chrome", trustAnchors: [ROOT_DER] },
            rootStore,
        });
        await fetchOnce(client);
        const opts = tlsCallOptions(0);
        expect(opts["certificateVerification"]).toBe("chrome");
        const received = opts["trustAnchors"] as readonly Uint8Array[];
        expect(received).toEqual([ROOT_DER]);
        expect(Object.isFrozen(received)).toBe(true);
        expect(received[0]).not.toBe(ROOT_DER); // a copy, not the caller's buffer
        // Explicit anchors win: the platform store is never resolved
        // (mutation guard: preferring the store over explicit anchors).
        expect(rootStore).not.toHaveBeenCalled();
    });

    it("chrome with certificatePolicy.trustAnchors: the policy store threads verbatim, no top-level anchors", async () => {
        const rootStore = vi.fn(() => [STORE_DER_A]);
        const { client } = makeClient({
            tls: { certificateVerification: "chrome", certificatePolicy: { trustAnchors: [POLICY_DER] } },
            rootStore,
        });
        await fetchOnce(client);
        const opts = tlsCallOptions(0);
        expect(opts["certificateVerification"]).toBe("chrome");
        const policy = opts["certificatePolicy"] as { readonly trustAnchors?: readonly Uint8Array[] };
        expect(policy.trustAnchors).toEqual([POLICY_DER]);
        expect(Object.isFrozen(policy.trustAnchors)).toBe(true);
        expect("trustAnchors" in opts).toBe(false);
        // The policy's own anchors are an explicit source: the store stays
        // untouched.
        expect(rootStore).not.toHaveBeenCalled();
    });

    it("chrome with an empty certificatePolicy.trustAnchors array: the key drops out and the platform store applies", async () => {
        const rootStore = vi.fn(() => [STORE_DER_A]);
        const { client } = makeClient({
            tls: { certificateVerification: "chrome", certificatePolicy: { trustAnchors: [] } },
            rootStore,
        });
        await fetchOnce(client);
        const opts = tlsCallOptions(0);
        const policy = opts["certificatePolicy"] as { readonly trustAnchors?: readonly Uint8Array[] };
        // Present-but-empty behaves exactly like absent (never an explicit
        // empty store handed to tls, never `trustAnchors: undefined`).
        expect("trustAnchors" in policy).toBe(false);
        expect(opts["trustAnchors"]).toEqual([STORE_DER_A]);
        expect(rootStore).toHaveBeenCalledTimes(1);
    });

    it("chrome with no anchor anywhere: the platform root store supplies the anchors, resolved EXACTLY ONCE", async () => {
        const rootStore = vi.fn(() => [STORE_DER_A, STORE_DER_B]);
        const { client } = makeClient({ tls: { certificateVerification: "chrome" }, rootStore });
        try {
            await client.fetch("https://a.test/");
            await client.fetch("https://b.test/");
            // Two origins → two dials → two handshakes, both verified against
            // the SAME store copy. Mutation guards killed here: resolving the
            // store per dial, or calling it twice at construction, both break
            // the exactly-once count.
            expect(mockConnectTls).toHaveBeenCalledTimes(2);
            expect(rootStore).toHaveBeenCalledTimes(1);
            for (const callIndex of [0, 1]) {
                const received = tlsCallOptions(callIndex)["trustAnchors"] as readonly Uint8Array[];
                // The anchors ARE the store's DER entries.
                expect(received).toEqual([STORE_DER_A, STORE_DER_B]);
                expect(Object.isFrozen(received)).toBe(true);
                expect(received[0]).not.toBe(STORE_DER_A); // copied + frozen, fetch-owned
            }
            expect(tlsCallOptions(0)["trustAnchors"]).toBe(tlsCallOptions(1)["trustAnchors"]);
        } finally {
            await client.close();
        }
    });

    it("custom with a sub-policy and no anchors: the policy threads verbatim and the store supplies the anchors", async () => {
        const rootStore = vi.fn(() => [STORE_DER_A]);
        const { client } = makeClient({
            tls: { certificateVerification: "custom", certificatePolicy: { allowUntrustedRoot: true } },
            rootStore,
        });
        await fetchOnce(client);
        const opts = tlsCallOptions(0);
        expect(opts["certificateVerification"]).toBe("custom");
        expect(opts["certificatePolicy"]).toEqual({ allowUntrustedRoot: true });
        expect(opts["trustAnchors"]).toEqual([STORE_DER_A]);
        expect(rootStore).toHaveBeenCalledTimes(1);
    });

    it("mutating an anchor-less caller certificatePolicy after createClient changes nothing either", async () => {
        // The policy object itself is copied + frozen even when it carries no
        // anchors (mutation guard: threading it by reference would let the
        // caller flip primitives under a live client).
        const callerPolicy = { allowUntrustedRoot: false };
        const rootStore = vi.fn(() => [STORE_DER_A]);
        const { client } = makeClient({
            tls: { certificateVerification: "custom", certificatePolicy: callerPolicy },
            rootStore,
        });
        try {
            callerPolicy.allowUntrustedRoot = true;
            await client.fetch("https://origin.test/");
            const policy = tlsCallOptions(0)["certificatePolicy"] as { readonly allowUntrustedRoot?: boolean };
            expect(policy.allowUntrustedRoot).toBe(false);
            expect(Object.isFrozen(policy)).toBe(true);
            expect(rootStore).toHaveBeenCalledTimes(1);
        } finally {
            await client.close();
        }
    });

    it("conflicting anchors WITHIN the tls surface are threaded verbatim — fetch adds no opinion", async () => {
        // tls rejects `trustAnchors` together with
        // `certificatePolicy.trustAnchors` with its own typed option error
        // before any I/O. fetch must not "help" by dropping either field.
        const { client } = makeClient({
            tls: {
                certificateVerification: "custom",
                trustAnchors: [ROOT_DER],
                certificatePolicy: { trustAnchors: [OTHER_ROOT_DER] },
            },
        });
        await fetchOnce(client);
        const opts = tlsCallOptions(0);
        expect(opts["trustAnchors"]).toEqual([ROOT_DER]);
        expect((opts["certificatePolicy"] as { readonly trustAnchors?: readonly Uint8Array[] }).trustAnchors)
            .toEqual([OTHER_ROOT_DER]);
    });

    it("mutating the caller's certificatePolicy after createClient changes nothing", async () => {
        // A dedicated mutable fixture: the shared DER consts must stay intact
        // for the byte comparisons below (the caller's own bytes get
        // corrupted on purpose here).
        const callerRoot = new Uint8Array([0x30, 0x06, 0x07, 0x08]);
        const callerPolicy: {
            allowUntrustedRoot?: boolean;
            trustAnchors?: Uint8Array[];
        } = { allowUntrustedRoot: false, trustAnchors: [callerRoot] };
        const { client } = makeClient({
            tls: { certificateVerification: "custom", certificatePolicy: callerPolicy },
        });
        try {
            // Mutate every surface the caller owns after the client froze its
            // copy: flip the primitive, corrupt the anchor bytes in place,
            // grow the anchor array.
            callerPolicy.allowUntrustedRoot = true;
            const callerAnchors = callerPolicy.trustAnchors as Uint8Array[];
            (callerAnchors[0] as Uint8Array).fill(0xff);
            callerAnchors.push(OTHER_ROOT_DER);
            await client.fetch("https://origin.test/");
            const opts = tlsCallOptions(0);
            const policy = opts["certificatePolicy"] as {
                readonly allowUntrustedRoot?: boolean;
                readonly trustAnchors?: readonly Uint8Array[];
            };
            // The dial carries the creation-time snapshot, frozen.
            expect(policy.allowUntrustedRoot).toBe(false);
            expect(policy.trustAnchors).toEqual([new Uint8Array([0x30, 0x06, 0x07, 0x08])]);
            expect(policy.trustAnchors).toHaveLength(1);
            expect(Object.isFrozen(policy)).toBe(true);
        } finally {
            await client.close();
        }
    });
});

// ---------------------------------------------------------------------------
// Typed errors at createClient — before any I/O
// ---------------------------------------------------------------------------

describe("tls policy — createClient validation (typed FetchConfigError, before any I/O)", () => {
    it("chrome with neither anchors nor a platform store raises FetchConfigError at createClient", () => {
        expect(() => makeClient({ tls: { certificateVerification: "chrome" } })).toThrow(FetchConfigError);
        try {
            createClient({
                events: stubEvents(),
                net: fakeNet,
                dns: fakeDns,
                crypto: stubCrypto,
                tls: { certificateVerification: "chrome" },
            });
            expect.unreachable("createClient should have thrown");
        } catch (err) {
            expect(err).toBeInstanceOf(FetchConfigError);
            expect((err as FetchConfigError).details["certificateVerification"]).toBe("chrome");
            expect((err as FetchConfigError).message).toContain("platform.trust.rootStore");
        }
        expect(mockConnectTls).not.toHaveBeenCalled(); // no I/O happened
    });

    it("a platform WITHOUT the trust bundle cannot satisfy a verifying mode either", () => {
        try {
            createClient({
                events: stubEvents(),
                net: fakeNet,
                dns: fakeDns,
                crypto: stubCrypto,
                platform: {}, // present platform, no trust capability
                tls: { certificateVerification: "custom" },
            });
            expect.unreachable("createClient should have thrown");
        } catch (err) {
            expect(err).toBeInstanceOf(FetchConfigError);
            expect((err as FetchConfigError).details["certificateVerification"]).toBe("custom");
        }
    });

    it("an empty runtime root store raises FetchConfigError instead of dialing with no anchors", () => {
        const rootStore = vi.fn(() => []);
        expect(() => makeClient({ tls: { certificateVerification: "chrome" }, rootStore }))
            .toThrow(FetchConfigError);
        expect(rootStore).toHaveBeenCalledTimes(1);
        expect(mockConnectTls).not.toHaveBeenCalled();
    });

    it("a fingerprint-owning key inside tls is rejected, naming the key", () => {
        // Every key tls's TlsOptions carries that is NOT caller policy — the
        // fingerprint fields must stay profile-owned; the rest belong to
        // fetch's own wiring (platform adapters, the dial, per-connection
        // knobs).
        const forbiddenKeys = [
            "profile",
            "cipherSuites",
            "extensionOrder",
            "keyShareGroups",
            "signatureAlgorithms",
            "alpnProtocols",
            "serverName",
            "transport",
            "handshakeTimeoutMs",
            "clock",
            "compression",
            "crypto",
            "events",
            "onDebug",
            "resumptionTicket",
        ];
        for (const key of forbiddenKeys) {
            const smuggled = { [key]: "not-allowed" } as unknown as TlsPolicy;
            try {
                createClient({
                    events: stubEvents(),
                    net: fakeNet,
                    dns: fakeDns,
                    crypto: stubCrypto,
                    tls: smuggled,
                });
                expect.unreachable(`createClient should have rejected tls.${key}`);
            } catch (err) {
                expect(err, `tls.${key} must raise FetchConfigError`).toBeInstanceOf(FetchConfigError);
                expect((err as FetchConfigError).details["key"]).toBe(key);
                expect((err as FetchConfigError).message).toContain(`tls.${key}`);
            }
        }
        expect(mockConnectTls).not.toHaveBeenCalled();
    });

    it("client-level trustAnchors + chrome: the client anchors thread and the store is never consulted", async () => {
        // The anchor-source order ends at the client-level option: the
        // runtime store applies only when NO explicit source exists anywhere
        // (mutation guard: dropping the client-level clause from the
        // explicit-anchors gate would resolve the store and silently replace
        // these anchors).
        const rootStore = vi.fn(() => [STORE_DER_A]);
        const { client } = makeClient({
            trustAnchors: [ROOT_DER],
            tls: { certificateVerification: "chrome" },
            rootStore,
        });
        await fetchOnce(client);
        const opts = tlsCallOptions(0);
        expect(opts["certificateVerification"]).toBe("chrome");
        expect(opts["trustAnchors"]).toEqual([ROOT_DER]);
        expect(Object.isFrozen(opts["trustAnchors"])).toBe(true);
        expect(rootStore).not.toHaveBeenCalled();
    });

    it("tls.trustAnchors beats the client-level trustAnchors option (explicit wins)", async () => {
        const rootStore = vi.fn(() => [STORE_DER_A]);
        const { client } = makeClient({
            trustAnchors: [ROOT_DER],
            tls: { certificateVerification: "chrome", trustAnchors: [OTHER_ROOT_DER] },
            rootStore,
        });
        await fetchOnce(client);
        const opts = tlsCallOptions(0);
        // The more specific tls surface owns the one connectTls anchor slot:
        // the client-level option stays unthreaded, the store stays untouched.
        expect(opts["trustAnchors"]).toEqual([OTHER_ROOT_DER]);
        expect(rootStore).not.toHaveBeenCalled();
    });

    it("tls.certificatePolicy.trustAnchors beats the client-level trustAnchors option too", async () => {
        const rootStore = vi.fn(() => [STORE_DER_A]);
        const { client } = makeClient({
            trustAnchors: [ROOT_DER],
            tls: { certificateVerification: "custom", certificatePolicy: { trustAnchors: [POLICY_DER] } },
            rootStore,
        });
        await fetchOnce(client);
        const opts = tlsCallOptions(0);
        // The per-policy store owns verification: NO top-level anchor key is
        // threaded (a double store is tls's own typed error), the
        // client-level option stays unthreaded, the store stays untouched.
        expect((opts["certificatePolicy"] as { trustAnchors?: readonly Uint8Array[] }).trustAnchors)
            .toEqual([POLICY_DER]);
        expect("trustAnchors" in opts).toBe(false);
        expect(rootStore).not.toHaveBeenCalled();
    });

    it("certificateVerification 'none' carrying tls.trustAnchors raises FetchConfigError at createClient", () => {
        // "none" skips every certificate check — tls rejects anchors beside
        // it at connectTls entry; fetch catches the contradiction HERE, at
        // the misconfiguration's call site, before any I/O.
        expect(() => makeClient({
            tls: { certificateVerification: "none", trustAnchors: [ROOT_DER] },
        })).toThrow(FetchConfigError);
        expect(mockConnectTls).not.toHaveBeenCalled();
    });

    it("certificateVerification 'none' carrying client-level trustAnchors raises FetchConfigError too", () => {
        expect(() => makeClient({
            trustAnchors: [ROOT_DER],
            tls: { certificateVerification: "none" },
        })).toThrow(FetchConfigError);
        expect(mockConnectTls).not.toHaveBeenCalled();
    });

    it("an empty DER buffer inside tls.trustAnchors raises FetchConfigError naming the option path", () => {
        try {
            makeClient({ tls: { trustAnchors: [ROOT_DER, new Uint8Array(0)] } });
            expect.unreachable("createClient should have thrown");
        } catch (err) {
            expect(err).toBeInstanceOf(FetchConfigError);
            expect((err as FetchConfigError).details["index"]).toBe(1);
            expect((err as FetchConfigError).message).toContain("tls.trustAnchors[1]");
        }
    });

    it("an empty DER buffer inside tls.certificatePolicy.trustAnchors names the nested path", () => {
        try {
            makeClient({
                tls: { certificateVerification: "custom", certificatePolicy: { trustAnchors: [new Uint8Array(0)] } },
            });
            expect.unreachable("createClient should have thrown");
        } catch (err) {
            expect(err).toBeInstanceOf(FetchConfigError);
            expect((err as FetchConfigError).message).toContain("tls.certificatePolicy.trustAnchors[0]");
        }
    });

    it("tls: null behaves exactly like an absent option (the chrome default applies)", async () => {
        const rootStore = vi.fn(() => [STORE_DER_A]);
        const { client } = makeClient({ tls: null as unknown as TlsPolicy, rootStore });
        await fetchOnce(client);
        const opts = tlsCallOptions(0);
        expect(opts["certificateVerification"]).toBe("chrome");
        expect("certificatePolicy" in opts).toBe(false);
        expect(opts["trustAnchors"]).toEqual([STORE_DER_A]);
        expect(rootStore).toHaveBeenCalledTimes(1);
    });

    it("tls.certificatePolicy: null behaves like an absent policy (the store applies)", async () => {
        const rootStore = vi.fn(() => [STORE_DER_A]);
        const { client } = makeClient({
            tls: {
                certificateVerification: "chrome",
                certificatePolicy: null as unknown as Exclude<TlsPolicy["certificatePolicy"], undefined>,
            },
            rootStore,
        });
        await fetchOnce(client);
        const opts = tlsCallOptions(0);
        expect(opts["certificateVerification"]).toBe("chrome");
        expect("certificatePolicy" in opts).toBe(false);
        expect(opts["trustAnchors"]).toEqual([STORE_DER_A]);
        expect(rootStore).toHaveBeenCalledTimes(1);
    });

    it("tls.trustAnchors: null behaves like an absent source (the store applies)", async () => {
        const rootStore = vi.fn(() => [STORE_DER_A]);
        const { client } = makeClient({
            tls: { certificateVerification: "chrome", trustAnchors: null as unknown as readonly Uint8Array[] },
            rootStore,
        });
        await fetchOnce(client);
        expect(tlsCallOptions(0)["trustAnchors"]).toEqual([STORE_DER_A]);
        expect(rootStore).toHaveBeenCalledTimes(1);
    });

    it("a THROWING platform.trust.rootStore raises FetchConfigError naming the store, cause kept", () => {
        const boom = new Error("trust bundle exploded");
        const rootStore = vi.fn((): readonly Uint8Array[] => {
            throw boom;
        });
        try {
            makeClient({ tls: { certificateVerification: "chrome" }, rootStore });
            expect.unreachable("createClient should have thrown");
        } catch (err) {
            expect(err).toBeInstanceOf(FetchConfigError);
            expect((err as FetchConfigError).message).toContain("platform.trust.rootStore() threw");
            expect((err as FetchConfigError).message).toContain("trust bundle exploded");
            expect((err as FetchConfigError).cause).toBe(boom);
            expect((err as FetchConfigError).details["certificateVerification"]).toBe("chrome");
        }
        // Exactly one store call, no I/O.
        expect(rootStore).toHaveBeenCalledTimes(1);
        expect(mockConnectTls).not.toHaveBeenCalled();
    });

    it("a root store throwing a NON-Error value is wrapped with the same typed error", () => {
        const rootStore = vi.fn((): readonly Uint8Array[] => {
            throw "not-an-error";
        });
        try {
            makeClient({ tls: { certificateVerification: "custom" }, rootStore });
            expect.unreachable("createClient should have thrown");
        } catch (err) {
            expect(err).toBeInstanceOf(FetchConfigError);
            expect((err as FetchConfigError).cause).toBeInstanceOf(Error);
            expect(((err as FetchConfigError).cause as Error).message).toBe("not-an-error");
        }
        expect(mockConnectTls).not.toHaveBeenCalled();
    });
});

// ---------------------------------------------------------------------------
// The policy survives redirects, resends and the proxied dial
// ---------------------------------------------------------------------------

describe("tls policy — survives redirects and resends", () => {
    it("a redirect to another https origin dials with the SAME policy", async () => {
        let http1Call = 0;
        mockConnectHttp1.mockImplementation(() => {
            http1Call += 1;
            // The first origin answers 302 → b.test; the redirected dial
            // answers 200.
            return Promise.resolve(scriptedHttp1Conn(http1Call === 1 ? [REDIRECT_RESPONSE] : [OK_RESPONSE]));
        });
        const { client } = makeClient({
            tls: { certificateVerification: "chrome", trustAnchors: [ROOT_DER] },
        });
        try {
            const response = (await client.fetch("https://a.test/start")) as { readonly status: number };
            expect(response.status).toBe(200);
            expect(mockConnectTls).toHaveBeenCalledTimes(2);
            // Both dials — before AND after the redirect — carry the same
            // policy, and the SAME frozen anchor copy (mutation guard:
            // dropping the threading anywhere on the pool/dial path).
            for (const callIndex of [0, 1]) {
                const opts = tlsCallOptions(callIndex);
                expect(opts["certificateVerification"]).toBe("chrome");
                expect(opts["trustAnchors"]).toEqual([ROOT_DER]);
            }
            expect(tlsCallOptions(0)["trustAnchors"]).toBe(tlsCallOptions(1)["trustAnchors"]);
        } finally {
            await client.close();
        }
    });

    it("a resend on a FRESH connection dials with the SAME policy", async () => {
        // Request 1 warms the pool (dial 1). Request 2 takes the REUSED
        // connection, which dies before any response headers (the
        // keep-alive reuse race — ConnectionClosedError, zero bytes) →
        // transparent resend on a fresh connection (dial 2). Every fresh dial
        // uses a conn that answers its first request and models a
        // server-closed peer afterwards, which is exactly what attempt 1 of
        // request 2 runs into.
        const { client } = makeClient({
            tls: {
                certificateVerification: "custom",
                trustAnchors: [ROOT_DER],
                certificatePolicy: { verifyHostname: true },
            },
        });
        try {
            const first = (await client.fetch("https://origin.test/warm")) as { readonly status: number };
            expect(first.status).toBe(200);
            expect(mockConnectTls).toHaveBeenCalledTimes(1);
            const second = (await client.fetch("https://origin.test/again")) as { readonly status: number };
            expect(second.status).toBe(200);
            // Dial 2 happened (the resend), and BOTH dials carry the same
            // policy. Mutation guard: losing the option on the resend path
            // breaks this.
            expect(mockConnectTls).toHaveBeenCalledTimes(2);
            for (const callIndex of [0, 1]) {
                const opts = tlsCallOptions(callIndex);
                expect(opts["certificateVerification"]).toBe("custom");
                expect(opts["trustAnchors"]).toEqual([ROOT_DER]);
                expect(opts["certificatePolicy"]).toEqual({ verifyHostname: true });
            }
            expect(tlsCallOptions(0)["trustAnchors"]).toBe(tlsCallOptions(1)["trustAnchors"]);
        } finally {
            await client.close();
        }
    });
});

// ---------------------------------------------------------------------------
// The proxied https dial carries the policy too (TLS ends at the origin)
// ---------------------------------------------------------------------------

// The CONNECT-tunnel fixtures mirror tests/proxy.test.ts: a callback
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

describe("tls policy — proxied https dial path", () => {
    it("an https origin through an HTTP CONNECT proxy: the tunneled handshake receives the policy", async () => {
        const socket = new FakeSocket();
        const net = new RecordingNet(() => socket);
        const { client } = makeClient({
            tls: { certificateVerification: "chrome", trustAnchors: [ROOT_DER] },
            net,
            proxy: PROXY_HTTP,
        });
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
            // handshake carries the same policy as a direct dial.
            expect(opts["serverName"]).toBe("origin.test");
            expect(opts["certificateVerification"]).toBe("chrome");
            expect(opts["trustAnchors"]).toEqual([ROOT_DER]);
            expect(Object.isFrozen(opts["trustAnchors"])).toBe(true);
        } finally {
            await client.close();
        }
    });
});

// ---------------------------------------------------------------------------
// establishConnection — the connectTls spread arms, unit-pinned
// ---------------------------------------------------------------------------

describe("establishConnection — tls policy spread", () => {
    it("spreads a mode-only policy: no anchor key is fabricated", async () => {
        await establishConnection(
            { id: "t" } as Transport,
            fakeProfile(),
            "origin.test",
            stubEvents(),
            stubCrypto,
            undefined,
            undefined,
            undefined,
            { certificateVerification: "none" },
        );
        const opts = tlsCallOptions(0);
        expect(opts["certificateVerification"]).toBe("none");
        expect("trustAnchors" in opts).toBe(false);
        expect("certificatePolicy" in opts).toBe(false);
    });

    it("spreads mode, policy and anchors together, verbatim", async () => {
        await establishConnection(
            { id: "t" } as Transport,
            fakeProfile(),
            "origin.test",
            stubEvents(),
            stubCrypto,
            undefined,
            undefined,
            undefined,
            {
                certificateVerification: "custom",
                certificatePolicy: { allowUntrustedRoot: true },
                trustAnchors: [ROOT_DER],
            },
        );
        const opts = tlsCallOptions(0);
        expect(opts["certificateVerification"]).toBe("custom");
        expect(opts["certificatePolicy"]).toEqual({ allowUntrustedRoot: true });
        expect(opts["trustAnchors"]).toEqual([ROOT_DER]);
    });

    it("adds NO policy key when no policy is given (direct callers keep today's shape)", async () => {
        await establishConnection(
            { id: "t" } as Transport,
            fakeProfile(),
            "origin.test",
            stubEvents(),
            stubCrypto,
            undefined,
        );
        const opts = tlsCallOptions(0);
        expect("certificateVerification" in opts).toBe(false);
        expect("certificatePolicy" in opts).toBe(false);
        expect("trustAnchors" in opts).toBe(false);
    });
});
