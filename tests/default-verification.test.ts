/**
 * Default certificate verification — Chrome-style over trust anchors.
 *
 * The DEFAULT (an absent `certificateVerification`) resolves to `"chrome"`:
 * every https connection verifies its chain against anchors resolved from
 * `tls.certificatePolicy.trustAnchors` > `tls.trustAnchors` > the client-level
 * `trustAnchors` option > `platform.trust.rootStore()`. These rows pin that
 * contract end to end against real loopback servers with the committed
 * fixtures: the ip-literal CA + its leaf (a chain that verifies) and a
 * self-signed leaf (a chain that cannot).
 *
 * The last row pins the failure PATH: a typed `TlsOptionsError` raised by the
 * TLS layer during connection establishment must reject the pending request
 * promptly — driven by an injected ManualClock, with no virtual time elapsed
 * — and must close the dialed socket rather than leak it.
 */

import { afterAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { createServer as createHttpsServer, type Server as HttpsServer } from "node:https";
import type { IncomingMessage, ServerResponse } from "node:http";
import { connect as netConnect, createServer as createNetServer, type Server as NetServer, type Socket as NetSocket } from "node:net";
import type { DnsResolver, IPAddress, Net, Socket } from "@browsercore/contracts";
import { TlsCertificateError, TlsOptionsError } from "@browsercore/tls";
import { createClient, FetchConfigError, FetchError } from "../src/index.js";
import { createNodeCryptoProvider } from "./helpers/node-crypto.js";
import { compression } from "./helpers/test-compression.js";
import { ManualClock } from "./helpers/manual-clock.js";
import { stubEvents } from "./helpers/test-platform.js";

const FIXTURES = fileURLToPath(new URL("./fixtures/certs/ip-literal/", import.meta.url));
const SELF_SIGNED = fileURLToPath(new URL("./fixtures/certs/self-signed/", import.meta.url));
const caDer = new Uint8Array(readFileSync(`${FIXTURES}ca.der`));
const leafKey = readFileSync(`${FIXTURES}leaf-key.pem`);
const leafPem = readFileSync(`${FIXTURES}leaf.pem`);
const selfSignedKey = readFileSync(`${SELF_SIGNED}leaf-key.pem`);
const selfSignedPem = readFileSync(`${SELF_SIGNED}leaf.pem`);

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

/** Loopback-only stub resolver — IP-literal dials never consult it. */
const loopbackDns: DnsResolver = {
    lookup: async (): Promise<readonly IPAddress[]> => [{ address: "127.0.0.1", family: 4 as const }],
};

/** Echo handler: JSON with the request Host header. */
function echoHandler(req: IncomingMessage, res: ServerResponse): void {
    const body = Buffer.from(JSON.stringify({ host: req.headers.host ?? null }));
    res.writeHead(200, { "content-type": "application/json", "content-length": body.length });
    res.end(body);
}

/** An https HTTP/1.1 server (ALPN pinned) presenting the given key/cert. */
async function listenHttps(key: Buffer | string, cert: Buffer | string): Promise<{ server: HttpsServer; port: number }> {
    return new Promise((resolve) => {
        const server = createHttpsServer({ key, cert, ALPNProtocols: ["http/1.1"] }, echoHandler);
        server.listen(0, "127.0.0.1", () => resolve({ server, port: (server.address() as { port: number }).port }));
    });
}

const signed = await listenHttps(leafKey, leafPem);
const selfSigned = await listenHttps(selfSignedKey, selfSignedPem);

afterAll(async () => {
    for (const entry of [signed, selfSigned]) {
        entry.server.closeAllConnections();
        await new Promise<void>((resolve) => entry.server.close(() => resolve()));
    }
});

describe("default certificate verification", () => {
    it("a platform without trust and no anchors raises FetchConfigError at createClient, with zero connections", () => {
        let connections = 0;
        const countingNet: Net = {
            connect(options): Socket {
                connections += 1;
                return nodeNet.connect(options);
            },
        };
        try {
            createClient({
                net: countingNet,
                dns: loopbackDns,
                events: stubEvents(),
                crypto: createNodeCryptoProvider(),
                compression,
            });
            expect.unreachable("createClient should have thrown");
        } catch (err) {
            expect(err).toBeInstanceOf(FetchConfigError);
            expect((err as FetchConfigError).kind).toBe("FetchConfigError");
            expect((err as FetchConfigError).details["certificateVerification"]).toBe("chrome");
        }
        expect(connections).toBe(0);
    });

    it("a platform root store anchors the default: a signed leaf succeeds, a self-signed leaf fails with the typed certificate error", async () => {
        const client = createClient({
            net: nodeNet,
            dns: loopbackDns,
            events: stubEvents(),
            crypto: createNodeCryptoProvider(),
            compression,
            platform: { trust: { rootStore: () => [caDer] } },
        });
        try {
            const verified = await client.fetch(`https://127.0.0.1:${signed.port}/`);
            expect(verified.status).toBe(200);

            let failure: Error | undefined;
            try {
                await client.fetch(`https://127.0.0.1:${selfSigned.port}/`);
            } catch (err) {
                failure = err as Error;
            }
            expect(failure).toBeInstanceOf(FetchError);
            expect((failure as FetchError).cause).toBeInstanceOf(TlsCertificateError);
        } finally {
            await client.close();
        }
    });

    it('certificateVerification "none" still accepts the self-signed leaf', async () => {
        const client = createClient({
            net: nodeNet,
            dns: loopbackDns,
            events: stubEvents(),
            crypto: createNodeCryptoProvider(),
            compression,
            tls: { certificateVerification: "none" },
        });
        try {
            const response = await client.fetch(`https://127.0.0.1:${selfSigned.port}/`);
            expect(response.status).toBe(200);
        } finally {
            await client.close();
        }
    });

    it("a typed TLS options error during establishment rejects promptly and closes the dialed socket", async () => {
        // Record the CLIENT-side socket the dial opens: the pool closes that
        // exact object when establishment fails, so its state is directly
        // observable without waiting for the server's accept event.
        const sockets: NetSocket[] = [];
        const recordingNet: Net = {
            connect(options): Socket {
                const socket = netConnect({
                    host: options.host,
                    port: options.port,
                    noDelay: options.noDelay,
                    localAddress: options.localAddress,
                    family: options.family,
                });
                sockets.push(socket);
                return socket as unknown as Socket;
            },
        };
        const server: NetServer = createNetServer(() => {});
        await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
        const port = (server.address() as { port: number }).port;
        const clock = new ManualClock();
        // "custom" with an out-of-range sub-policy is accepted by fetch's
        // boundary and rejected by the TLS layer at connectTls entry — after
        // the TCP transport is open, i.e. during connection establishment.
        const client = createClient({
            net: recordingNet,
            dns: loopbackDns,
            events: stubEvents(),
            crypto: createNodeCryptoProvider(),
            compression,
            clock,
            tls: {
                certificateVerification: "custom",
                trustAnchors: [caDer],
                certificatePolicy: { minimumRsaKeyBits: 512 },
            },
        });
        try {
            let failure: Error | undefined;
            try {
                await client.fetch(`https://127.0.0.1:${port}/`);
            } catch (err) {
                failure = err as Error;
            }
            expect(failure).toBeInstanceOf(FetchError);
            expect((failure as FetchError).cause).toBeInstanceOf(TlsOptionsError);
            // Prompt: the rejection came from the handshake, not the timeout —
            // no virtual time elapsed on the injected Clock.
            expect(clock.monotonic()).toBe(0);
            expect(clock.arms).toEqual([30_000]);
            // The dialed socket was closed, not left half-open for the peer.
            expect(sockets).toHaveLength(1);
            expect(sockets[0]?.writableEnded).toBe(true);
        } finally {
            await client.close();
            for (const socket of sockets) {
                socket.destroy();
            }
            await new Promise<void>((resolve) => server.close(() => resolve()));
        }
    });
});
