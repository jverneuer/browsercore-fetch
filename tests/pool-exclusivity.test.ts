/**
 * Pool exclusivity for HTTP/1.1 (#109).
 *
 * A pooled HTTP/1.1 connection carries ONE request at a time: http1's
 * `request()` is serial over a single shared read buffer, so a second request
 * handed the same connection is written on the same socket and a response is
 * delivered to whichever waiter reads next — silently pairing bodies with the
 * wrong URLs. A connection with a request in flight must be exclusive; a
 * concurrent request to the same origin opens another connection.
 *
 * These tests are server-observed against a real loopback `node:http` server
 * that answers every URL with a body unique to that URL. Every result body is
 * compared with its own URL, and the server counts how many distinct sockets
 * carried the requests.
 */

import { afterAll, describe, expect, it } from "vitest";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { connect as netConnect, type Socket as NetSocket } from "node:net";
import type { DnsResolver, Net, Socket } from "@browsercore/contracts";
import { createClient, type FetchClient } from "../src/client.js";
import { compression } from "./helpers/test-compression.js";
import { stubEvents } from "./helpers/test-platform.js";

/** Real node:net adapter; every dial target here is a loopback literal. */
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

/**
 * A resolver that is never consulted: every URL below is an IP literal, which
 * the transport dials directly. Present because the plain-http dial path
 * requires a dns adapter to exist.
 */
const fixtureDns: DnsResolver = {
    lookup: async () => [{ address: "127.0.0.1", family: 4 }],
};

interface ServerHarness {
    readonly origin: string;
    /** Distinct server-side sockets that carried at least one request. */
    readonly requestSockets: ReadonlySet<NetSocket>;
    /** Requests served per server-side socket. */
    readonly requestCounts: ReadonlyMap<NetSocket, number>;
    close(): Promise<void>;
}

/**
 * Start a loopback HTTP/1.1 server that echoes a body unique to the request
 * target. Tracks the server-side socket of every request so a test can tell
 * one kept-alive connection from several.
 */
async function startServer(): Promise<ServerHarness> {
    const requestSockets = new Set<NetSocket>();
    const requestCounts = new Map<NetSocket, number>();
    const openSockets = new Set<NetSocket>();
    const server: Server = createServer((req: IncomingMessage, res: ServerResponse) => {
        const socket = req.socket;
        requestSockets.add(socket);
        requestCounts.set(socket, (requestCounts.get(socket) ?? 0) + 1);
        const body = `body:${req.url ?? "/"}`;
        res.writeHead(200, { "content-type": "text/plain", "content-length": Buffer.byteLength(body) });
        res.end(body);
    });
    server.on("connection", (socket: NetSocket) => {
        openSockets.add(socket);
        socket.on("close", () => {
            openSockets.delete(socket);
        });
    });
    await new Promise<void>((resolve) => {
        server.listen(0, "127.0.0.1", () => resolve());
    });
    const address = server.address();
    if (address === null || typeof address === "string") {
        throw new Error("loopback server did not bind a port");
    }
    return {
        origin: `http://127.0.0.1:${address.port}`,
        requestSockets,
        requestCounts,
        close: async () => {
            for (const socket of openSockets) {
                socket.destroy();
            }
            await new Promise<void>((resolve) => {
                server.close(() => resolve());
            });
        },
    };
}

const servers: ServerHarness[] = [];

afterAll(async () => {
    for (const server of servers) {
        await server.close();
    }
});

/** A client wired to the real loopback dial path (plain http needs no crypto). */
function makeClient(): FetchClient {
    return createClient({
        net: nodeNet,
        dns: fixtureDns,
        events: stubEvents(),
        compression,
        tls: { certificateVerification: "none" },
        timeoutMs: 15_000,
    });
}

interface Outcome {
    readonly path: string;
    readonly body: string | undefined;
    readonly error: string | undefined;
}

/**
 * Fetch `paths` with a worker pool of `concurrency`, preserving per-path
 * outcomes. A rejected request is recorded, not thrown, so the body
 * comparison reports the mismatch (or the failure) for its own URL.
 */
async function fetchConcurrently(
    client: FetchClient,
    origin: string,
    paths: readonly string[],
    concurrency: number,
): Promise<Outcome[]> {
    const outcomes: Outcome[] = new Array(paths.length);
    let nextIndex = 0;
    async function worker(): Promise<void> {
        for (;;) {
            const index = nextIndex;
            nextIndex += 1;
            if (index >= paths.length) {
                return;
            }
            const path = paths[index]!;
            try {
                const response = await client.fetch(`${origin}${path}`);
                outcomes[index] = { path, body: await response.text(), error: undefined };
            } catch (err) {
                outcomes[index] = {
                    path,
                    body: undefined,
                    error: err instanceof Error ? err.message : String(err),
                };
            }
        }
    }
    await Promise.all(Array.from({ length: concurrency }, () => worker()));
    return outcomes;
}

/** Paths 0..count-1; the server's body for `/item-i` is `body:/item-i`. */
function itemPaths(count: number): string[] {
    return Array.from({ length: count }, (_unused, index) => `/item-${index}`);
}

/** Assert every outcome's body is the unique body its own URL requested. */
function expectEveryBodyMatchesItsPath(outcomes: readonly Outcome[]): void {
    const mismatched = outcomes.filter((outcome) => outcome.body !== `body:${outcome.path}`);
    expect(
        mismatched.map((outcome) => `${outcome.path} -> ${outcome.body ?? `ERROR ${outcome.error}`}`),
    ).toEqual([]);
}

describe("pool — an HTTP/1.1 connection with a request in flight is exclusive (#109)", () => {
    it("sequential requests to one origin reuse ONE connection", async () => {
        const server = await startServer();
        servers.push(server);
        const client = makeClient();
        try {
            const first = await client.fetch(`${server.origin}/seq-1`);
            const second = await client.fetch(`${server.origin}/seq-2`);
            expect(await first.text()).toBe("body:/seq-1");
            expect(await second.text()).toBe("body:/seq-2");
            // Keep-alive: both requests rode ONE server-side socket.
            expect(server.requestSockets.size).toBe(1);
            const served = Array.from(server.requestSockets).reduce(
                (total, socket) => total + (server.requestCounts.get(socket) ?? 0),
                0,
            );
            expect(served).toBe(2);
        } finally {
            await client.close();
        }
    });

    it("concurrent requests at concurrency 2 every body matches its URL", async () => {
        const server = await startServer();
        servers.push(server);
        const client = makeClient();
        try {
            // Warm one pooled keep-alive connection so the concurrent workers
            // take an IDLE entry (the shared-entry path), not a fresh race.
            const warmup = await client.fetch(`${server.origin}/warmup`);
            expect(await warmup.text()).toBe("body:/warmup");

            const outcomes = await fetchConcurrently(client, server.origin, itemPaths(48), 2);
            expectEveryBodyMatchesItsPath(outcomes);
        } finally {
            await client.close();
        }
    });

    it("concurrent requests at concurrency 8 every body matches its URL", async () => {
        const server = await startServer();
        servers.push(server);
        const client = makeClient();
        try {
            const warmup = await client.fetch(`${server.origin}/warmup`);
            expect(await warmup.text()).toBe("body:/warmup");

            const outcomes = await fetchConcurrently(client, server.origin, itemPaths(48), 8);
            expectEveryBodyMatchesItsPath(outcomes);
        } finally {
            await client.close();
        }
    });

    it("concurrent requests open at least TWO connections", async () => {
        const server = await startServer();
        servers.push(server);
        const client = makeClient();
        try {
            const warmup = await client.fetch(`${server.origin}/warmup`);
            expect(await warmup.text()).toBe("body:/warmup");
            const socketsAfterWarmup = server.requestSockets.size;

            await fetchConcurrently(client, server.origin, itemPaths(8), 8);
            expect(server.requestSockets.size - socketsAfterWarmup).toBeGreaterThanOrEqual(2);
        } finally {
            await client.close();
        }
    });
});
