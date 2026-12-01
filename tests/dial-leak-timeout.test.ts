/**
 * A request that times out during an unfinished TLS handshake must not leak
 * the client TCP socket (#111).
 *
 * A dial is stored in the pool only after its handshake resolves, so a pending
 * establishment is reachable nowhere else: the old timeout path had no
 * `pooledRef` to tear down, and `drain()`/close() closed only pooled entries.
 * The pool now tracks in-flight dials: the request's own timeout aborts its
 * dial (destroying the socket), and `client.close()` aborts whatever dial is
 * still pending. Both are observed here on the SERVER side, through a real
 * loopback `node:net` peer that accepts and never speaks TLS.
 */

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { connect as netConnect, createServer as createNetServer, type Server as NetServer, type Socket as NetSocket } from "node:net";
import type { DnsResolver, IPAddress, Net, Socket } from "@browsercore/contracts";
import { createClient, FetchError, FetchTimeoutError } from "../src/index.js";
import { bounded } from "./helpers/bounded.js";
import { createNodeCryptoProvider } from "./helpers/node-crypto.js";
import { compression } from "./helpers/test-compression.js";
import { stubEvents } from "./helpers/test-platform.js";

/** Real node:net adapter; every CLIENT socket is recorded too. */
const clientSockets: NetSocket[] = [];
const nodeNet: Net = {
    connect(options): Socket {
        const socket = netConnect({
            host: options.host,
            port: options.port,
            noDelay: options.noDelay,
            localAddress: options.localAddress,
            family: options.family,
        });
        clientSockets.push(socket);
        return socket as unknown as Socket;
    },
};

const loopbackDns: DnsResolver = {
    lookup: async (): Promise<readonly IPAddress[]> => [{ address: "127.0.0.1", family: 4 as const }],
};

let server: NetServer;
let port = 0;
/** Accepted (server-side) sockets in connection order. */
const accepted: NetSocket[] = [];
/** Per accepted socket: resolves when that socket closes. */
const serverCloses = new Map<NetSocket, Promise<void>>();

beforeAll(async () => {
    server = createNetServer((socket) => {
        // Accept and stay silent: the TLS handshake never completes.
        accepted.push(socket);
        // A forceful client teardown arrives as ECONNRESET; without a listener
        // Node raises it as an uncaught exception instead of closing quietly.
        socket.on("error", () => {});
        // Stay silent on content but keep the stream flowing, like every real
        // TLS peer: a paused socket never processes the peer's FIN, so its
        // "close" event cannot fire even after the socket is destroyed.
        socket.resume();
        serverCloses.set(
            socket,
            new Promise<void>((resolve) => socket.once("close", () => resolve())),
        );
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    port = (server.address() as { port: number }).port;
});

afterAll(async () => {
    for (const socket of accepted) {
        socket.destroy();
    }
    for (const socket of clientSockets) {
        socket.destroy();
    }
    await new Promise<void>((resolve) => server.close(() => resolve()));
});

/** Poll until `predicate` holds; fails after a generous bound. */
async function waitFor(predicate: () => boolean, what: string, timeoutMs = 2_000): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (!predicate()) {
        if (Date.now() > deadline) {
            throw new Error(`timed out after ${timeoutMs}ms waiting for: ${what}`);
        }
        await new Promise((resolve) => setTimeout(resolve, 10));
    }
}

/** A client aimed at the silent TLS peer. */
function makeClient(timeoutMs: number, dns: DnsResolver = loopbackDns): ReturnType<typeof createClient> {
    return createClient({
        net: nodeNet,
        dns,
        events: stubEvents(),
        crypto: createNodeCryptoProvider(),
        compression,
        tls: { certificateVerification: "none" },
        timeoutMs,
    });
}

/**
 * Resolver stub that answers loopback only after `delayMs`, so a test can
 * settle the request (timeout or close) while DNS/connect is still pending
 * and then watch what happens to the socket that appears afterwards.
 */
function slowDns(delayMs: number): { readonly dns: DnsResolver; readonly lookups: () => number } {
    let lookups = 0;
    return {
        dns: {
            lookup: async () => {
                lookups += 1;
                await new Promise((resolve) => setTimeout(resolve, delayMs));
                return [{ address: "127.0.0.1", family: 4 as const }];
            },
        },
        lookups: () => lookups,
    };
}

describe("in-flight dial teardown (#111)", () => {
    it("a request timeout during the handshake destroys its own dial (no close() needed)", async () => {
        const client = makeClient(300);
        let failure: unknown;
        try {
            await client.fetch(`https://127.0.0.1:${port}/`);
        } catch (err) {
            failure = err;
        }
        expect(failure).toBeInstanceOf(FetchTimeoutError);
        expect((failure as FetchTimeoutError).timeoutMs).toBe(300);
        // The server observes its socket close: the dial's raw socket was
        // destroyed on the timeout path, before any close().
        await waitFor(() => accepted.length === 1, "server-side accept");
        await bounded(serverCloses.get(accepted[0] as NetSocket) as Promise<void>, "server-side socket close");
        await client.close();
        expect(clientSockets.every((socket) => socket.destroyed)).toBe(true);
    });

    it("client.close() aborts a dial still in progress", async () => {
        const client = makeClient(30_000);
        // The rejection handler is attached up front: the abort arrives while
        // close() and the server-side close observation are still in flight,
        // and a bare `await pending` later would look like an unhandled
        // rejection to the runner.
        const pending = client.fetch(`https://127.0.0.1:${port}/`).then(
            () => undefined,
            (err: unknown) => err,
        );
        await waitFor(() => accepted.length === 2, "second server-side accept");
        await client.close();
        await bounded(serverCloses.get(accepted[1] as NetSocket) as Promise<void>, "server-side socket close");
        // The request whose dial was aborted cannot complete.
        const failure: unknown = await pending;
        expect(failure).toBeInstanceOf(FetchError);
    });

    it("a timeout during DNS resolution still destroys the socket that appears later", async () => {
        const { dns } = slowDns(250);
        const client = makeClient(20, dns);
        const index = accepted.length;
        let failure: unknown;
        try {
            await client.fetch(`https://delayed-timeout.test:${port}/`);
        } catch (err) {
            failure = err;
        }
        expect(failure).toBeInstanceOf(FetchTimeoutError);
        expect((failure as FetchTimeoutError).timeoutMs).toBe(20);
        // The abort lands while DNS is pending; once the resolver answers and
        // the raw socket exists, the aborted dial must destroy it.
        await waitFor(() => accepted.length > index, "server-side accept");
        await bounded(serverCloses.get(accepted[index] as NetSocket) as Promise<void>, "server-side socket close");
        await client.close();
        expect(clientSockets.every((socket) => socket.destroyed)).toBe(true);
    });

    it("client.close() during DNS resolution destroys the socket that appears later", async () => {
        const { dns, lookups } = slowDns(250);
        const client = makeClient(30_000, dns);
        const index = accepted.length;
        const pending = client.fetch(`https://delayed-close.test:${port}/`).then(
            () => undefined,
            (err: unknown) => err,
        );
        // The dial strategy consults the resolver for both families up
        // front, so any positive count means DNS is still pending.
        await waitFor(() => lookups() >= 1, "resolver invoked");
        await client.close();
        await waitFor(() => accepted.length > index, "server-side accept");
        await bounded(serverCloses.get(accepted[index] as NetSocket) as Promise<void>, "server-side socket close");
        const failure: unknown = await pending;
        expect(failure).toBeInstanceOf(FetchError);
    });
});
