/**
 * Wire-level test for the profile-declared h2-only default headers
 * (`Http2Profile.http2DefaultHeaders`): a REAL @browsercore/http2 stack over
 * an in-memory transport pair (the preface-ping-wire.test.ts setup — only the
 * TCP dial and the TLS dial are faked), asserting what the request HEADERS
 * actually decode to.
 *
 * The chrome-140 profile declares `priority: u=0, i` — the decoded request
 * headers carry it. edge-120 declares no h2 default headers and sends none. A
 * caller-supplied `priority` wins, with a single value on the wire.
 *
 * These headers are H2-ONLY: real browsers never send them over HTTP/1.1. The
 * second describe pins the other half of the contract — an HTTP/1.1 request
 * through the same profiles carries NO `priority` (chrome-140) and no
 * `priority`/`te` (firefox-135) — over the transportFactory h1 harness.
 */
import { describe, expect, it, vi } from "vitest";
import type { ProfileId } from "@browsercore/contracts";
import { createClient } from "../src/client.js";
import { createTestPlatform } from "./helpers/test-platform.js";
import { FakeHttp2Server, FakeTlsConnection, H2FakeTransport, type H2FakeResponse } from "./h2-server.js";
import { makeHttp1Harness, okResponse, type FakeRequest } from "./helpers/fake-http1-server.js";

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

describe("http2.http2DefaultHeaders — wire behavior through fetch", () => {
    it("chrome-140: the request carries the profile-declared priority header (u=0, i)", async () => {
        installH2Backend();
        const client = createClient({ platform: createTestPlatform(), profile: "chrome-140" });
        try {
            const resp = await client.fetch("https://example.com/h2-defaults");
            expect(resp.status).toBe(200);
            const headers = capturedRequests[0];
            // The real chrome-140 data declares { priority: "u=0, i" }.
            expect(headers?.get("priority")).toBe("u=0, i");
        } finally {
            await client.close();
        }
    });

    it("edge-120: no priority header — the profile declares no h2 default headers", async () => {
        installH2Backend();
        const client = createClient({ platform: createTestPlatform(), profile: "edge-120" });
        try {
            const resp = await client.fetch("https://example.com/h2-defaults");
            expect(resp.status).toBe(200);
            expect(capturedRequests[0]?.has("priority")).toBe(false);
        } finally {
            await client.close();
        }
    });

    it("a caller-supplied priority header wins — one value on the wire, never two", async () => {
        installH2Backend();
        const client = createClient({ platform: createTestPlatform(), profile: "chrome-140" });
        try {
            const resp = await client.fetch("https://example.com/caller", {
                headers: { priority: "u=1" },
            });
            expect(resp.status).toBe(200);
            const headers = capturedRequests[0];
            // The request header map is a Map: the profile default never
            // overwrites the caller's entry, so the HPACK block encodes
            // exactly one priority field — the caller's value.
            expect(headers?.get("priority")).toBe("u=1");
        } finally {
            await client.close();
        }
    });
});

describe("h2-only default headers never reach the HTTP/1.1 wire", () => {
    /** Harness whose handler records every parsed HTTP/1.1 request. */
    function installH1Backend(profileId: string): {
        readonly client: ReturnType<typeof createClient>;
        readonly requests: FakeRequest[];
    } {
        const requests: FakeRequest[] = [];
        const harness = makeHttp1Harness(
            (req) => {
                requests.push(req);
                return okResponse();
            },
            { profile: profileId as ProfileId },
        );
        return { client: harness.client, requests };
    }

    it("chrome-140 over HTTP/1.1: no priority header — the profile default stays h2-only", async () => {
        const backend = installH1Backend("chrome-140");
        try {
            const resp = await backend.client.fetch("http://example.com/h1-defaults");
            expect(resp.status).toBe(200);
            const req = backend.requests[0];
            // Positive control: the request really ran through the chrome-140
            // profile (its HTTP/1.1 defaults and host are on the wire).
            expect(req?.headers.get("user-agent")).toContain("Chrome/140.0.0.0");
            expect(req?.headers.has("host")).toBe(true);
            // The h2-only default NEVER reaches the h1 wire.
            expect(req?.headers.has("priority")).toBe(false);
        } finally {
            await backend.client.close();
        }
    });

    it("firefox-135 over HTTP/1.1: no priority and no te — both profile defaults stay h2-only", async () => {
        const backend = installH1Backend("firefox-135");
        try {
            const resp = await backend.client.fetch("http://example.com/h1-defaults");
            expect(resp.status).toBe(200);
            const req = backend.requests[0];
            expect(req?.headers.get("user-agent")).toContain("Firefox/135.0");
            expect(req?.headers.has("priority")).toBe(false);
            expect(req?.headers.has("te")).toBe(false);
        } finally {
            await backend.client.close();
        }
    });
});
