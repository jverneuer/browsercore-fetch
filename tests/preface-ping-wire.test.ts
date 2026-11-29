/**
 * Wire-level tests for the `prefacePing` client option through fetch: a REAL
 * @browsercore/http2 connection over the real TLS→Transport adapter, with
 * only the TLS dial faked (an in-memory pair + a scripted HTTP/2 peer that
 * completes the preface, answers requests and ACKs PINGs).
 *
 * Enabled: after an idle gap longer than `idleMs`, the next request's HEADERS
 * must be preceded by a PING frame (stream 0, non-ACK) — Chromium's
 * MaybeSendPrefacePing. Default (option absent): no PING is ever written —
 * the wire behavior is unchanged when the check is off.
 *
 * The idle gap is a real ~30 ms wait against an `idleMs` of 1 ms: the
 * precondition (elapsed > idleMs) is satisfied by construction (30 > 1), so
 * the assertion is arithmetic, not a race on timing.
 */
import { describe, expect, it, vi } from "vitest";
import { FRAME_HEADER_LENGTH, FrameType, parseFrame, parseFrameHeader, type Frame } from "@browsercore/http2";
import { createClient } from "../src/client.js";
import { createTestPlatform } from "./helpers/test-platform.js";
import { FakeHttp2Server, FakeTlsConnection, H2FakeTransport, type H2FakeResponse } from "./h2-server.js";

// ---------------------------------------------------------------------------
// Fakes for the two real-boundary seams: the TCP dial (in-memory pair) and
// the TLS dial (FakeTlsConnection reporting ALPN h2, bridged to a scripted
// FakeHttp2Server). Everything between — pool, adapter, connectHttp2, HPACK,
// frames — is the production code under test.
// ---------------------------------------------------------------------------

const pairs: Array<{ client: H2FakeTransport; server: H2FakeTransport }> = [];
const recorders: FrameRecorder[] = [];
const mockConnect = vi.hoisted(() => vi.fn());
const mockConnectTls = vi.hoisted(() => vi.fn());

vi.mock("@browsercore/transport", async (importOriginal) => {
    const actual = await importOriginal<typeof import("@browsercore/transport")>();
    return {
        ...actual,
        connect: (opts: unknown) => mockConnect(opts),
    };
});
vi.mock("@browsercore/tls", async (importOriginal) => {
    const actual = await importOriginal<typeof import("@browsercore/tls")>();
    return {
        ...actual,
        connectTls: (opts: unknown) => mockConnectTls(opts),
    };
});

/** Every byte the client wrote, in order — parsed into frames at assertion time. */
class FrameRecorder {
    private readonly bytes: number[] = [];
    private done = false;

    public constructor(transport: H2FakeTransport) {
        transport.on("data", (chunk: Uint8Array) => {
            if (this.done) return;
            for (const byte of chunk) this.bytes.push(byte);
        });
    }

    public finish(): Frame[] {
        this.done = true;
        // Strip the 24-byte client connection preface, then parse frames.
        const raw = Uint8Array.from(this.bytes.slice(24));
        const frames: Frame[] = [];
        let offset = 0;
        while (offset + FRAME_HEADER_LENGTH <= raw.length) {
            const header = parseFrameHeader(raw.subarray(offset));
            const total = FRAME_HEADER_LENGTH + header.length;
            if (offset + total > raw.length) break;
            frames.push(parseFrame(raw.subarray(offset, offset + total)));
            offset += total;
        }
        return frames;
    }
}

/** Wire the mocked dial chain for one client: pair + recorder + scripted h2 server. */
function installH2Backend(): void {
    pairs.length = 0;
    recorders.length = 0;
    mockConnect.mockReset().mockImplementation(async () => {
        const pair = H2FakeTransport.pair();
        pairs.push(pair);
        recorders.push(new FrameRecorder(pair.server));
        return pair.client;
    });
    mockConnectTls.mockReset().mockImplementation(async (opts: { transport: H2FakeTransport }) => {
        const pair = pairs.find((p) => p.client === opts.transport) as { client: H2FakeTransport; server: H2FakeTransport };
        new FakeHttp2Server(pair.server, (): H2FakeResponse => ({ status: 200, body: "ok" }));
        return new FakeTlsConnection(pair.client, "h2");
    });
}

function delay(ms: number): Promise<void> {
    return new Promise((resolve) => {
        setTimeout(resolve, ms);
    });
}

/** Indexes of the request HEADERS frames (client streams are odd: 1, 3, …). */
function requestHeaderIndexes(frames: Frame[]): number[] {
    const out: number[] = [];
    for (const [i, frame] of frames.entries()) {
        if (frame.type === 0x1 && frame.streamId % 2 === 1) out.push(i);
    }
    return out;
}

describe("prefacePing — wire behavior through fetch", () => {
    it("enabled: the first request after an idle gap is preceded by a PING (stream 0, non-ACK)", async () => {
        installH2Backend();
        const client = createClient({
            platform: createTestPlatform(),
            prefacePing: { idleMs: 1, hungMs: 5_000 },
        });
        try {
            // Request 1 establishes the connection (the handshake's SETTINGS
            // exchange is read activity). After an idle gap longer than
            // idleMs — 30ms vs 1ms — request 2 must ping before its HEADERS.
            const r1 = await client.fetch("https://example.com/one");
            expect(r1.status).toBe(200);
            await delay(30);
            const r2 = await client.fetch("https://example.com/two");
            expect(r2.status).toBe(200);
            expect(await r2.text()).toBe("ok");

            // Stop recording BEFORE the drain: client.close() tears the h2
            // session down and its close-path frames are not under test.
            const frames = recorders[0]?.finish() ?? [];
            const headerIdx = requestHeaderIndexes(frames);
            expect(headerIdx.length).toBeGreaterThanOrEqual(2);
            const secondRequestIdx = headerIdx[1] as number;
            const firstRequestIdx = headerIdx[0] as number;
            // A non-ACK PING (type 0x6, stream 0) written after request 1 and
            // before request 2's HEADERS — the preface check firing.
            const between = frames.slice(firstRequestIdx + 1, secondRequestIdx);
            const ping = between.find((frame): frame is Extract<Frame, { type: typeof FrameType.PING }> => frame.type === FrameType.PING);
            expect(ping).toBeDefined();
            expect(ping?.streamId).toBe(0);
            expect(ping?.ack).toBe(false);
        } finally {
            await client.close();
        }
    });

    it("default (option absent): no PING is ever written — same requests, same responses", async () => {
        installH2Backend();
        const client = createClient({ platform: createTestPlatform() });
        try {
            const r1 = await client.fetch("https://example.com/one");
            expect(r1.status).toBe(200);
            await delay(30);
            const r2 = await client.fetch("https://example.com/two");
            expect(r2.status).toBe(200);

            // Stop recording BEFORE the drain: client.close() tears the h2
            // session down and its close-path frames are not under test.
            const frames = recorders[0]?.finish() ?? [];
            // Two requests flowed; the client wrote no PING of any kind.
            expect(requestHeaderIndexes(frames).length).toBeGreaterThanOrEqual(2);
            expect(frames.some((frame) => frame.type === 0x6)).toBe(false);
        } finally {
            await client.close();
        }
    });
});
