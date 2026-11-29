/**
 * Wire-level test for the HTTP/2 request header ORDER: a REAL
 * @browsercore/http2 stack over an in-memory transport pair (the
 * preface-ping-wire.test.ts setup — only the TCP dial and the TLS dial are
 * faked), asserting the HPACK-decoded request header order.
 *
 * Real Chrome serializes its h2 request as `:method | :authority | :scheme |
 * :path | <profiled headers in http1.headerOrder order> | … |
 * accept-encoding | accept-language | priority` (captures/_probe/output/
 * chrome136.json sent frame HEADERS; the chrome-131 oracle is identical).
 * fetch derives the regular-header order from `profile.http1.headerOrder`
 * minus `host`/`connection` and lets everything the list does not name (the
 * h2-only `priority` default, caller-supplied extras) append after it.
 *
 * The pinned orders kill three regressions: the h2-only defaults applied in
 * the shared header assembly BEFORE caller headers (the appended tail
 * reorders), the h2 dial not receiving `headerOrder` at all
 * (accept-encoding/accept-language swap — the profile's http1 default order
 * in the header map has accept-language first), and `host`/`connection`
 * surviving into the derived order list (a caller-supplied `connection` is
 * reordered to the front instead of appending).
 */
import { describe, expect, it, vi } from "vitest";
import { createClient } from "../src/client.js";
import { createTestPlatform } from "./helpers/test-platform.js";
import { FakeHttp2Server, FakeTlsConnection, H2FakeTransport, type H2FakeResponse } from "./h2-server.js";

const pairs: Array<{ client: H2FakeTransport; server: H2FakeTransport }> = [];
const capturedRequests: Array<ReadonlyMap<string, string>> = [];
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

/** Wire the mocked dial chain for one client: pair + scripted h2 server. */
function installH2Backend(): void {
    pairs.length = 0;
    capturedRequests.length = 0;
    mockConnect.mockReset().mockImplementation(async () => {
        const pair = H2FakeTransport.pair();
        pairs.push(pair);
        return pair.client;
    });
    mockConnectTls.mockReset().mockImplementation(async (opts: { transport: H2FakeTransport }) => {
        const pair = pairs.find((p) => p.client === opts.transport) as { client: H2FakeTransport; server: H2FakeTransport };
        new FakeHttp2Server(pair.server, (req): H2FakeResponse => {
            capturedRequests.push(req.headers);
            return { status: 200, body: "ok" };
        });
        return new FakeTlsConnection(pair.client, "h2");
    });
}

/** chrome-140's profiled order: pseudo-headers, then the http1-derived list. */
const CHROME140_CAPTURE_ORDER: readonly string[] = [
    ":method",
    ":authority",
    ":scheme",
    ":path",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "upgrade-insecure-requests",
    "user-agent",
    "accept",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-user",
    "sec-fetch-dest",
    "accept-encoding",
    "accept-language",
    "priority",
];

describe("h2 request header order — chrome-140 vs the chrome-136 capture", () => {
    it("a plain GET serializes exactly in the captured order (priority appends last)", async () => {
        installH2Backend();
        const client = createClient({ platform: createTestPlatform(), profile: "chrome-140" });
        try {
            const resp = await client.fetch("https://example.com/order");
            expect(resp.status).toBe(200);
            const headers = capturedRequests[0];
            expect(headers ? [...headers.keys()] : []).toEqual([...CHROME140_CAPTURE_ORDER]);
        } finally {
            await client.close();
        }
    });

    it("a caller-supplied header outside the profile order appends BEFORE the h2-only default", async () => {
        installH2Backend();
        const client = createClient({ platform: createTestPlatform(), profile: "chrome-140" });
        try {
            const resp = await client.fetch("https://example.com/order", {
                headers: { "x-trace": "1" },
            });
            expect(resp.status).toBe(200);
            const headers = capturedRequests[0];
            // The profiled headers keep the captured order; the appended tail
            // is the caller header first, the h2-only `priority` default last
            // (the default is applied in the h2 dispatcher, after the whole
            // caller header map exists).
            const expected = [...CHROME140_CAPTURE_ORDER.slice(0, -1), "x-trace", "priority"];
            expect(headers ? [...headers.keys()] : []).toEqual(expected);
            expect(headers?.get("x-trace")).toBe("1");
            expect(headers?.get("priority")).toBe("u=0, i");
        } finally {
            await client.close();
        }
    });

    it("host and connection stay out of the order: a caller-supplied connection appends, it is not reordered into the profiled block", async () => {
        installH2Backend();
        const client = createClient({ platform: createTestPlatform(), profile: "chrome-140" });
        try {
            const resp = await client.fetch("https://example.com/order", {
                headers: { connection: "keep-alive" },
            });
            expect(resp.status).toBe(200);
            const headers = capturedRequests[0];
            // `connection` is an HTTP/1.1 hop-by-hop header (`host` is folded
            // into `:authority`): neither may order an h2 HEADERS block, so a
            // caller-supplied `connection` appends after the profiled headers
            // instead of taking the front position its http1.list slot would
            // give it.
            const expected = [...CHROME140_CAPTURE_ORDER.slice(0, -1), "connection", "priority"];
            expect(headers ? [...headers.keys()] : []).toEqual(expected);
            // The caller's host copy never survives the h2 wire either.
            expect(headers?.has("host")).toBe(false);
        } finally {
            await client.close();
        }
    });
});
