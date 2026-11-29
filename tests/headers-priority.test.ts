/**
 * Mapping tests for the profile-declared HEADERS priority block:
 * `Http2Profile.headersPriority` (@browsercore/profiles ≥ 0.2.8) must land on
 * `Http2Options.initialPriority` (@browsercore/http2 ≥ 0.2.19) so every
 * request HEADERS frame on the connection carries the block. A profile that
 * declares no block must leave the key ABSENT (not `undefined`) from the
 * options object, so the http2 layer keeps its no-priority wire behavior
 * byte-for-byte. The wire-level HEADERS bytes are covered in
 * headers-priority-wire.test.ts.
 */
import { describe, expect, it, vi } from "vitest";
import { EventEmitter } from "node:events";
import { getProfile, type BrowserProfile, type Http2Profile, type ProfileId } from "@browsercore/profiles";
import type { Http2Options, Http2Connection, Http2ConnectionId, Http2Response, PriorityFields } from "@browsercore/http2";
import type { TlsSessionId, TlsState } from "@browsercore/tls";
import type { Transport, TransportId, TransportState } from "@browsercore/transport";

// ---------------------------------------------------------------------------
// Mocks: the TLS dial (to drive the ALPN h2 branch of establishConnection)
// and the h2 dial (to capture the exact Http2Options it passes down).
// ---------------------------------------------------------------------------

const mockConnectTls = vi.hoisted(() => vi.fn());
const mockConnectHttp1 = vi.hoisted(() => vi.fn());
const mockConnectHttp2 = vi.hoisted(() => vi.fn());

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
import { establishConnection } from "../src/dispatch.js";
// eslint-disable-next-line import/first
import { profileHttp2Config } from "../src/profile.js";
// eslint-disable-next-line import/first
import { stubEvents } from "./helpers/test-platform.js";
// eslint-disable-next-line import/first
import { deterministicCrypto } from "./helpers/test-crypto.js";

const crypto = deterministicCrypto;

/** Build a minimal valid profile with an optional http2 override block. */
function makeProfile(http2Override: Partial<Http2Profile> = {}): BrowserProfile {
    return {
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
            ...http2Override,
        },
        http1: {
            defaultHeaders: {},
            headerOrder: [],
            connection: "keep-alive",
            acceptEncoding: "gzip",
        },
    } as unknown as BrowserProfile;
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

/** Dial an h2 connection for `profile` and return the Http2Options captured. */
async function capturedH2Options(profile: BrowserProfile): Promise<Http2Options> {
    mockConnectTls.mockReset().mockImplementation(async () => fakeTlsConn("h2"));
    mockConnectHttp1.mockReset();
    mockConnectHttp2.mockReset().mockImplementation(async () => fakeH2Conn());
    await establishConnection(neverTransport(), profile, "example.com", stubEvents(), crypto, undefined, undefined, undefined);
    expect(mockConnectHttp2).toHaveBeenCalledTimes(1);
    return mockConnectHttp2.mock.calls[0]?.[0] as Http2Options;
}

describe("profileHttp2Config — headersPriority mapping", () => {
    it("chrome-140: copies the declared block verbatim (on-wire weight byte 0xff)", () => {
        const config = profileHttp2Config(getProfile("chrome-140"));
        expect(config.headersPriority).toEqual({ exclusive: true, streamDependency: 0, weight: 0xff });
    });

    it("safari-17: copies the declared block verbatim (0xfe is NOT coerced to 0xff)", () => {
        const config = profileHttp2Config(getProfile("safari-17"));
        expect(config.headersPriority).toEqual({ exclusive: false, streamDependency: 0, weight: 0xfe });
    });

    it("edge-120: the field stays undefined (the profile declares no block)", () => {
        const config = profileHttp2Config(getProfile("edge-120"));
        expect(config.headersPriority).toBeUndefined();
    });

    it("a profile without the field maps to undefined — no block is invented", () => {
        const config = profileHttp2Config(makeProfile());
        expect(config.headersPriority).toBeUndefined();
    });

    it("a forged declared block is copied field-by-field, verbatim", () => {
        const config = profileHttp2Config(
            makeProfile({ headersPriority: { exclusive: false, streamDependency: 0, weight: 0xfe } }),
        );
        expect(config.headersPriority).toEqual({ exclusive: false, streamDependency: 0, weight: 0xfe });
    });
});

describe("headersPriority — dial threading through establishConnection", () => {
    it("chrome-140: the h2 options carry initialPriority with the declared values", async () => {
        const h2options = await capturedH2Options(getProfile("chrome-140"));
        const priority = h2options.initialPriority as PriorityFields | undefined;
        expect(priority).toEqual({ exclusive: true, streamDependency: 0, weight: 0xff });
    });

    it("edge-120: the options carry NO initialPriority key — absent, not undefined-valued", async () => {
        const h2options = await capturedH2Options(getProfile("edge-120"));
        expect("initialPriority" in h2options).toBe(false);
    });

    it("a profile without the field: the options carry NO initialPriority key", async () => {
        const h2options = await capturedH2Options(makeProfile());
        expect("initialPriority" in h2options).toBe(false);
    });
});
