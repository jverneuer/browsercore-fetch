/**
 * Wire-level test for the HTTP/1.1 request header ORDER (#112).
 *
 * `profileHttp1Config()` returned `headerOrder` but nothing on the HTTP/1.1
 * path read it, and `http1.connection` had no reader anywhere: every request
 * went out in defaultHeaders object-key order with Host appended last and no
 * `Connection` header. Header order is a standard fingerprint signal, so these
 * rows pin, against a REAL loopback HTTP/1.1 server, that each profile family
 * serializes exactly its declared order (case-normalized) and carries
 * `Connection: keep-alive`.
 */

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createServer as createHttpServer, type Server as HttpServer } from "node:http";
import { connect as netConnect } from "node:net";
import type { DnsResolver, IPAddress, Net, Socket } from "@browsercore/contracts";
import { getProfile, type ProfileId } from "@browsercore/profiles";
import { createClient, type FetchClient } from "../src/index.js";
import { compression } from "./helpers/test-compression.js";
import { stubEvents } from "./helpers/test-platform.js";

/** Real node:net adapter (the dial target is loopback only). */
const nodeNet: Net = {
    connect(options): Socket {
        return netConnect({
            host: options.host,
            port: options.port,
            noDelay: options.noDelay,
            localAddress: options.localAddress,
            family: options.family,
        }) as unknown as Socket;
    },
};

/** Loopback-only stub resolver. */
const loopbackDns: DnsResolver = {
    lookup: async (): Promise<readonly IPAddress[]> => [{ address: "127.0.0.1", family: 4 as const }],
};

/** One captured request: raw field names in wire order, plus the raw block. */
interface Captured {
    readonly names: readonly string[];
    readonly rawHeaders: readonly string[];
}

let server: HttpServer;
let port = 0;
const captured: Captured[] = [];

beforeAll(async () => {
    server = createHttpServer((req, res) => {
        const names: string[] = [];
        for (let index = 0; index < req.rawHeaders.length; index += 2) {
            names.push((req.rawHeaders[index] ?? "").toLowerCase());
        }
        captured.push({ names, rawHeaders: [...req.rawHeaders] });
        res.writeHead(200, { "content-length": 2 });
        res.end("ok");
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    port = (server.address() as { port: number }).port;
});

afterAll(async () => {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
});

/** A client on the real plaintext HTTP path (no TLS, so no crypto needed). */
function makeClient(profile: ProfileId): FetchClient {
    return createClient({
        net: nodeNet,
        dns: loopbackDns,
        events: stubEvents(),
        compression,
        profile,
        // Plaintext HTTP never handshakes; a verification mode would need an
        // anchor source at createClient for nothing.
        tls: { certificateVerification: "none" },
    });
}

/** The profile's declared HTTP/1.1 order, lowercased for case-insensitive comparison. */
function declaredOrder(id: ProfileId): readonly string[] {
    const profile = getProfile(id);
    if (profile === undefined) {
        throw new Error(`unknown profile fixture: ${id}`);
    }
    return profile.http1.headerOrder.map((name) => name.toLowerCase());
}

describe("HTTP/1.1 header order — the profile's declared sequence on the wire (#112)", () => {
    it("chrome-140 sends exactly its headerOrder, Title-Cased, with Connection: keep-alive", async () => {
        const client = makeClient("chrome-140");
        try {
            const response = await client.fetch(`http://127.0.0.1:${port}/`);
            expect(response.status).toBe(200);
            const last = captured[captured.length - 1];
            expect(last?.names).toEqual([...declaredOrder("chrome-140")]);
            // Chrome's wire casing is Title-Cased; the normalized names above
            // already prove order, so assert the casing mode separately — and on
            // MULTI-token names: Host/Connection are single tokens, so they come
            // out identical under the old first-letter-only casing and cannot
            // detect a regression to it (which is how http1 0.2.12 once failed to
            // load at all; see #120).
            const rawNames = last?.rawHeaders.filter((_, i) => i % 2 === 0) ?? [];
            expect(rawNames).toEqual([
                "Host",
                "Connection",
                "sec-ch-ua",
                "sec-ch-ua-mobile",
                "sec-ch-ua-platform",
                "Upgrade-Insecure-Requests",
                "User-Agent",
                "Accept",
                "Sec-Fetch-Site",
                "Sec-Fetch-Mode",
                "Sec-Fetch-User",
                "Sec-Fetch-Dest",
                "Accept-Encoding",
                "Accept-Language",
            ]);
            // The two single-token fields keep their values pinned too.
            expect(last?.rawHeaders.slice(0, 4)).toEqual([
                "Host",
                `127.0.0.1:${port}`,
                "Connection",
                "keep-alive",
            ]);
        } finally {
            await client.close();
        }
    });

    it("chrome-158 sends exactly its headerOrder, Title-Cased, with Connection: keep-alive", async () => {
        // Same shape as the chrome-140 row above: the profile's declared order
        // is the wire order, normalized here for case-insensitive comparison.
        // chrome-158's http1 order is the same Chrome block (host, connection,
        // sec-ch-ua, … accept-language).
        const client = makeClient("chrome-158");
        try {
            const response = await client.fetch(`http://127.0.0.1:${port}/`);
            expect(response.status).toBe(200);
            const last = captured[captured.length - 1];
            expect(last?.names).toEqual([...declaredOrder("chrome-158")]);
            const rawNames = last?.rawHeaders.filter((_, i) => i % 2 === 0) ?? [];
            expect(rawNames).toEqual([
                "Host",
                "Connection",
                "sec-ch-ua",
                "sec-ch-ua-mobile",
                "sec-ch-ua-platform",
                "Upgrade-Insecure-Requests",
                "User-Agent",
                "Accept",
                "Sec-Fetch-Site",
                "Sec-Fetch-Mode",
                "Sec-Fetch-User",
                "Sec-Fetch-Dest",
                "Accept-Encoding",
                "Accept-Language",
            ]);
            expect(last?.rawHeaders.slice(0, 4)).toEqual([
                "Host",
                `127.0.0.1:${port}`,
                "Connection",
                "keep-alive",
            ]);
        } finally {
            await client.close();
        }
    });

    it("firefox-135 sends exactly its headerOrder with lowercase field names", async () => {
        const client = makeClient("firefox-135");
        try {
            const response = await client.fetch(`http://127.0.0.1:${port}/`);
            expect(response.status).toBe(200);
            const last = captured[captured.length - 1];
            expect(last?.names).toEqual([...declaredOrder("firefox-135")]);
            expect(last?.rawHeaders[0]).toBe("host");
        } finally {
            await client.close();
        }
    });

    it("safari-18 sends exactly its headerOrder with lowercase field names", async () => {
        const client = makeClient("safari-18");
        try {
            const response = await client.fetch(`http://127.0.0.1:${port}/`);
            expect(response.status).toBe(200);
            const last = captured[captured.length - 1];
            expect(last?.names).toEqual([...declaredOrder("safari-18")]);
            expect(last?.rawHeaders[0]).toBe("host");
        } finally {
            await client.close();
        }
    });

    it("caller extras append after the profiled block; an explicit header keeps its slot", async () => {
        const client = makeClient("chrome-140");
        try {
            const response = await client.fetch(`http://127.0.0.1:${port}/`, {
                headers: { "x-trace": "1", "x-another": "2", accept: "application/json" },
            });
            expect(response.status).toBe(200);
            const last = captured[captured.length - 1];
            const declared = declaredOrder("chrome-140");
            // The explicit `accept` overrides the value but stays at the
            // profile's accept slot; the two unnamed extras append in order.
            expect(last?.names).toEqual([...declared, "x-trace", "x-another"]);
            expect(last?.names[declared.indexOf("accept")]).toBe("accept");
        } finally {
            await client.close();
        }
    });
});
