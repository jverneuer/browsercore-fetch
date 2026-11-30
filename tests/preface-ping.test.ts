/**
 * Threading tests for the `prefacePing` client option (the HTTP/2 preface
 * PING connection check): `FetchClientOptions.prefacePing` must land on the
 * pool options and from there on the `Http2Options` of every h2 dial, ABSENT
 * (not `undefined`) when the option is off so the http2 layer keeps its
 * check-off behavior byte-for-byte. The wire-level enabled/disabled behavior
 * through fetch is covered in preface-ping-wire.test.ts.
 */
import { describe, expect, it, vi } from "vitest";
import { EventEmitter } from "node:events";
import type { Http2Options, Http2Connection, Http2ConnectionId, Http2Response } from "@browsercore/http2";
import type { TlsSessionId, TlsState } from "@browsercore/tls";
import type { Transport, TransportId, TransportState } from "@browsercore/transport";
import type { BrowserProfile, ProfileId } from "@browsercore/profiles";

// ---------------------------------------------------------------------------
// Mocks: the pool (to capture what createClient threads into PoolOptions),
// the TLS dial (to drive the ALPN branch of establishConnection), and the h2
// dial (to capture the exact Http2Options establishConnection passes down).
// ---------------------------------------------------------------------------

const createPoolMock = vi.hoisted(() => vi.fn());
const mockConnectTls = vi.hoisted(() => vi.fn());
const mockConnectHttp1 = vi.hoisted(() => vi.fn());
const mockConnectHttp2 = vi.hoisted(() => vi.fn());

vi.mock("../src/pool.js", () => ({
    createPool: (...args: unknown[]) => createPoolMock(...args),
}));
vi.mock("@browsercore/tls", async (importOriginal) => {
    const actual = await importOriginal<typeof import("@browsercore/tls")>();
    return {
        ...actual,
        connectTls: (opts: unknown) => mockConnectTls(opts),
    };
});
vi.mock("@browsercore/http1", async (importOriginal) => {
    const actual = await importOriginal<typeof import("@browsercore/http1")>();
    return {
        ...actual,
        connectHttp1: (opts: unknown) => mockConnectHttp1(opts),
    };
});
vi.mock("@browsercore/http2", async (importOriginal) => {
    const actual = await importOriginal<typeof import("@browsercore/http2")>();
    return {
        ...actual,
        connectHttp2: (opts: unknown) => mockConnectHttp2(opts),
    };
});

// Import AFTER the mocks are registered.
// eslint-disable-next-line import/first
import { createClient } from "../src/client.js";
// eslint-disable-next-line import/first
import { establishConnection } from "../src/dispatch.js";
// eslint-disable-next-line import/first
import { stubEvents } from "./helpers/test-platform.js";
// eslint-disable-next-line import/first
import { deterministicCrypto } from "./helpers/test-crypto.js";

const crypto = deterministicCrypto;

function stubPool(): void {
    createPoolMock.mockReset();
    createPoolMock.mockReturnValue({
        getConnection: vi.fn(),
        release: vi.fn(),
        teardown: vi.fn(),
        drain: vi.fn().mockResolvedValue(undefined),
    });
}

function fakeTlsConn(alpnProtocol: string) {
    return Object.assign(new EventEmitter(), {
        id: "tls-fake" as TlsSessionId,
        alpnProtocol,
        state: { state: "open" } as TlsState,
        write: vi.fn().mockResolvedValue(undefined),
        read: vi.fn().mockResolvedValue({ payload: new Uint8Array(0) }),
        close: vi.fn().mockResolvedValue(undefined),
    });
}

function fakeH2Conn(): Http2Connection {
    return {
        id: "h2-fake" as Http2ConnectionId,
        settings: {},
        async request(): Promise<Http2Response> {
            throw new Error("fake h2 conn: request() is not supported by this test");
        },
        async goaway(): Promise<void> {},
        async ping(): Promise<bigint> {
            return 0n;
        },
        async close(): Promise<void> {},
        async waitForSettingsAck(_timeoutMs: number): Promise<void> {},
    };
}

function neverTransport(): Transport {
    return {
        id: "never-transport" as TransportId,
        state: { state: "open" } as TransportState,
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
}

const profile: BrowserProfile = {
    id: "default" as ProfileId,
    name: "default",
    version: "0.0.0",
    tls: {
        cipherSuites: ["TLS_AES_128_GCM_SHA256"],
        extensionOrder: [0, 10, 11, 13, 16, 23, 27, 35, 43, 45, 51, 65281],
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

describe("prefacePing — client option threading", () => {
    it("createClient threads the option value into the pool options verbatim", () => {
        stubPool();
        const client = createClient({ events: stubEvents(), prefacePing: { idleMs: 4, hungMs: 9 }, tls: { certificateVerification: "none" } });
        expect(createPoolMock).toHaveBeenCalledTimes(1);
        const poolOptions = createPoolMock.mock.calls[0]?.[0] as Http2Options;
        expect(poolOptions.prefacePing).toEqual({ idleMs: 4, hungMs: 9 });
        return client.close();
    });

    it("the option is ABSENT (not undefined) from the pool options by default — check off", () => {
        stubPool();
        const client = createClient({ events: stubEvents(), tls: { certificateVerification: "none" } });
        const poolOptions = createPoolMock.mock.calls[0]?.[0] as Http2Options;
        expect("prefacePing" in poolOptions).toBe(false);
        return client.close();
    });
});

describe("prefacePing — dial threading through establishConnection", () => {
    it("an https h2 dial passes the option through to connectHttp2 verbatim", async () => {
        mockConnectTls.mockReset().mockImplementation(async () => fakeTlsConn("h2"));
        mockConnectHttp1.mockReset();
        mockConnectHttp2.mockReset().mockImplementation(async () => fakeH2Conn());
        await establishConnection(neverTransport(), profile, "example.com", stubEvents(), crypto, undefined, undefined, { idleMs: 2, hungMs: 7 });
        expect(mockConnectHttp2).toHaveBeenCalledTimes(1);
        const h2options = mockConnectHttp2.mock.calls[0]?.[0] as Http2Options;
        expect(h2options.prefacePing).toEqual({ idleMs: 2, hungMs: 7 });
    });

    it("with the option off, the connectHttp2 options carry NO prefacePing key — wire behavior unchanged", async () => {
        mockConnectTls.mockReset().mockImplementation(async () => fakeTlsConn("h2"));
        mockConnectHttp1.mockReset();
        mockConnectHttp2.mockReset().mockImplementation(async () => fakeH2Conn());
        await establishConnection(neverTransport(), profile, "example.com", stubEvents(), crypto, undefined, undefined, undefined);
        expect(mockConnectHttp2).toHaveBeenCalledTimes(1);
        const h2options = mockConnectHttp2.mock.calls[0]?.[0] as Http2Options;
        expect("prefacePing" in h2options).toBe(false);
    });

    it("the option never reaches the HTTP/1.1 dial path (no h2 connection to configure)", async () => {
        mockConnectTls.mockReset().mockImplementation(async () => fakeTlsConn("http/1.1"));
        mockConnectHttp1.mockReset().mockImplementation(async () => {
            throw new Error("fake http1 conn: end of test path");
        });
        mockConnectHttp2.mockReset();
        await expect(
            establishConnection(neverTransport(), profile, "example.com", stubEvents(), crypto, undefined, undefined, { idleMs: 2, hungMs: 7 }),
        ).rejects.toThrow("end of test path");
        expect(mockConnectHttp2).not.toHaveBeenCalled();
        expect(mockConnectHttp1).toHaveBeenCalledTimes(1);
    });
});
