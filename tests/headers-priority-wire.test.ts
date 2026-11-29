/**
 * Wire-level tests for the profile-declared HEADERS priority block: a REAL
 * @browsercore/http2 stack over an in-memory transport pair (the
 * preface-ping-wire.test.ts setup: only the TCP dial and the TLS dial are
 * faked — pool, adapter, connectHttp2, HPACK and framing are the production
 * code under test).
 *
 * With the chrome-140 profile every request HEADERS frame carries flags 0x25
 * (END_STREAM | END_HEADERS | PRIORITY) and the 5-byte priority block
 * `80 00 00 00 ff` before the header block fragment — byte-pinned from the
 * raw frame bytes. With a profile that declares no block (edge-120) and with
 * a profile-less client, HEADERS carries no PRIORITY flag and no block. The
 * profile-declared default h2 HEADERS (`priority: u=0, i`) are covered in
 * http2-default-headers-wire.test.ts.
 */
import { describe, expect, it, vi } from "vitest";
import { FRAME_HEADER_LENGTH, FrameType, parseFrame, parseFrameHeader, type Frame, type HeadersFrame } from "@browsercore/http2";
import { createClient } from "../src/client.js";
import { createTestPlatform } from "./helpers/test-platform.js";
import { FakeHttp2Server, FakeTlsConnection, H2FakeTransport, type H2FakeResponse } from "./h2-server.js";

// ---------------------------------------------------------------------------
// Fakes for the two real-boundary seams (same shape as preface-ping-wire).
// ---------------------------------------------------------------------------

const pairs: Array<{ client: H2FakeTransport; server: H2FakeTransport }> = [];
const recorders: RawFrameRecorder[] = [];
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

/** A parsed frame PLUS the exact raw bytes it was parsed from. */
interface RecordedFrame {
    readonly frame: Frame;
    readonly raw: Uint8Array;
}

/** Every byte the client wrote, kept per-frame (raw slices + parsed frames). */
class RawFrameRecorder {
    private readonly bytes: number[] = [];
    private done = false;

    public constructor(transport: H2FakeTransport) {
        transport.on("data", (chunk: Uint8Array) => {
            if (this.done) return;
            for (const byte of chunk) this.bytes.push(byte);
        });
    }

    public finish(): RecordedFrame[] {
        this.done = true;
        // Strip the 24-byte client connection preface, then split frames,
        // keeping each frame's raw byte slice alongside its parsed form.
        const raw = Uint8Array.from(this.bytes.slice(24));
        const frames: RecordedFrame[] = [];
        let offset = 0;
        while (offset + FRAME_HEADER_LENGTH <= raw.length) {
            const header = parseFrameHeader(raw.subarray(offset));
            const total = FRAME_HEADER_LENGTH + header.length;
            if (offset + total > raw.length) break;
            frames.push({
                frame: parseFrame(raw.subarray(offset, offset + total)),
                raw: raw.slice(offset, offset + total),
            });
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
        recorders.push(new RawFrameRecorder(pair.server));
        return pair.client;
    });
    mockConnectTls.mockReset().mockImplementation(async (opts: { transport: H2FakeTransport }) => {
        const pair = pairs.find((p) => p.client === opts.transport) as { client: H2FakeTransport; server: H2FakeTransport };
        new FakeHttp2Server(pair.server, (): H2FakeResponse => ({ status: 200, body: "ok" }));
        return new FakeTlsConnection(pair.client, "h2");
    });
}

/** The recorded request HEADERS frames (client streams are odd: 1, 3, …). */
function requestHeaders(records: RecordedFrame[]): Array<RecordedFrame & { readonly frame: HeadersFrame }> {
    return records.flatMap(({ frame, raw }) =>
        frame.type === FrameType.HEADERS && frame.streamId % 2 === 1
            ? [{ frame: frame as HeadersFrame, raw }]
            : [],
    );
}

describe("headersPriority — wire behavior through fetch", () => {
    it("chrome-140: every request HEADERS frame has flags 0x25 and the block 80 00 00 00 ff (byte-pinned)", async () => {
        installH2Backend();
        const client = createClient({ platform: createTestPlatform(), profile: "chrome-140" });
        try {
            const r1 = await client.fetch("https://example.com/one");
            expect(r1.status).toBe(200);
            const r2 = await client.fetch("https://example.com/two");
            expect(r2.status).toBe(200);

            // Stop recording BEFORE the drain: client.close() tears the h2
            // session down and its close-path frames are not under test.
            const records = recorders[0]?.finish() ?? [];
            const headers = requestHeaders(records);
            expect(headers.length).toBe(2);
            for (const { frame, raw } of headers) {
                // Flags byte (raw byte 4): END_STREAM | END_HEADERS | PRIORITY.
                expect(frame.flags).toBe(0x25);
                expect(raw[4]).toBe(0x25);
                // The 5-byte priority block precedes the header block
                // fragment: exclusive bit + dependency 0, weight 0xff.
                const block = Array.from(raw.slice(FRAME_HEADER_LENGTH, FRAME_HEADER_LENGTH + 5));
                expect(block).toEqual([0x80, 0x00, 0x00, 0x00, 0xff]);
                // The parser decodes the same triple.
                expect(frame.priority).toEqual({ exclusive: true, streamDependency: 0, weight: 0xff });
            }
        } finally {
            await client.close();
        }
    });

    it("edge-120: request HEADERS carries no PRIORITY flag and no priority block", async () => {
        installH2Backend();
        const client = createClient({ platform: createTestPlatform(), profile: "edge-120" });
        try {
            const r1 = await client.fetch("https://example.com/one");
            expect(r1.status).toBe(200);

            const records = recorders[0]?.finish() ?? [];
            const headers = requestHeaders(records);
            expect(headers.length).toBe(1);
            for (const { frame, raw } of headers) {
                // END_STREAM | END_HEADERS only — the no-priority shape.
                expect(frame.flags).toBe(0x05);
                expect(raw[4]).toBe(0x05);
                // No 5-byte block before the header block fragment: the
                // payload starts with the HPACK literal directly.
                const head = Array.from(raw.slice(FRAME_HEADER_LENGTH, FRAME_HEADER_LENGTH + 5));
                expect(head).not.toEqual([0x80, 0x00, 0x00, 0x00, 0xff]);
                expect(frame.priority).toBeUndefined();
            }
        } finally {
            await client.close();
        }
    });

    it("profile-less client: request HEADERS carries no PRIORITY flag and no priority block", async () => {
        installH2Backend();
        const client = createClient({ platform: createTestPlatform() });
        try {
            const r1 = await client.fetch("https://example.com/one");
            expect(r1.status).toBe(200);

            const records = recorders[0]?.finish() ?? [];
            const headers = requestHeaders(records);
            expect(headers.length).toBe(1);
            for (const { frame, raw } of headers) {
                expect(frame.flags).toBe(0x05);
                expect(raw[4]).toBe(0x05);
                expect(frame.priority).toBeUndefined();
            }
        } finally {
            await client.close();
        }
    });
});
