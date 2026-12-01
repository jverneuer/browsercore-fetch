/**
 * An ALPN mismatch surfaces fetch's typed `ProtocolError` (#115).
 *
 * `ProtocolError` was exported and documented but never constructed: an ALPN
 * rejection rejected with a base `FetchError` whose cause chain carried the TLS
 * alert, so every documented `instanceof ProtocolError` branch was dead code.
 * The typed TLS error now carries the peer alert structurally
 * (`TlsHandshakeError.receivedAlert`); a `no_application_protocol` (120)
 * becomes a `ProtocolError` naming the offered protocols, with the TLS error
 * preserved on `cause`. Any other alert — e.g. `decode_error` (50) — is not an
 * ALPN failure and must keep surfacing as the generic `FetchError`.
 */

import { afterAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { createServer as createHttpsServer, type Server as HttpsServer } from "node:https";
import { connect as netConnect, createServer as createNetServer, type Server as NetServer } from "node:net";
import type { DnsResolver, IPAddress, Net, Socket } from "@browsercore/contracts";
import { TlsHandshakeError } from "@browsercore/tls";
import { createClient, FetchError, ProtocolError } from "../src/index.js";
import { bounded } from "./helpers/bounded.js";
import { createNodeCryptoProvider } from "./helpers/node-crypto.js";
import { compression } from "./helpers/test-compression.js";
import { stubEvents } from "./helpers/test-platform.js";

const SELF_SIGNED = fileURLToPath(new URL("./fixtures/certs/self-signed/", import.meta.url));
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

/** Loopback-only stub resolver (IP-literal dials never consult it). */
const loopbackDns: DnsResolver = {
    lookup: async (): Promise<readonly IPAddress[]> => [{ address: "127.0.0.1", family: 4 as const }],
};

/** An https server whose ALPN list has NO overlap with the client's offers. */
async function listenAlpnMismatch(): Promise<{ server: HttpsServer; port: number }> {
    return new Promise((resolve) => {
        const server = createHttpsServer({ key: selfSignedKey, cert: selfSignedPem, ALPNProtocols: ["h3"] }, (_req, res) => {
            res.writeHead(200);
            res.end("ok");
        });
        server.listen(0, "127.0.0.1", () => resolve({ server, port: (server.address() as { port: number }).port }));
    });
}

/** A raw server that immediately sends one fatal TLS alert record. */
async function listenRawAlert(description: number): Promise<{ server: NetServer; port: number }> {
    return new Promise((resolve) => {
        // ContentType.alert (21), legacy record version, length 2, level=fatal(2),
        // description as given.
        const record = new Uint8Array([0x15, 0x03, 0x03, 0x00, 0x02, 0x02, description]);
        const server = createNetServer((socket) => {
            // Answer the ClientHello: a server that rejects before reading the
            // request is not a real TLS peer, and an immediate pre-read write
            // can race the client's record pump.
            socket.once("data", () => {
                socket.write(record);
            });
        });
        server.listen(0, "127.0.0.1", () => resolve({ server, port: (server.address() as { port: number }).port }));
    });
}

const mismatch = await listenAlpnMismatch();
const decodeError = await listenRawAlert(50);

/** Close a loopback server, dropping live connections so close() settles. */
async function closeServer(server: HttpsServer | NetServer): Promise<void> {
    if ("closeAllConnections" in server) {
        server.closeAllConnections();
    }
    await new Promise<void>((resolve) => server.close(() => resolve()));
}

afterAll(async () => {
    await closeServer(mismatch.server);
    await closeServer(decodeError.server);
});

function makeClient(): ReturnType<typeof createClient> {
    return createClient({
        net: nodeNet,
        dns: loopbackDns,
        events: stubEvents(),
        crypto: createNodeCryptoProvider(),
        compression,
        tls: { certificateVerification: "none" },
    });
}

describe("ALPN rejection — typed ProtocolError (#115)", () => {
    it("a server that rejects every offered protocol yields ProtocolError with the offered list", async () => {
        const client = makeClient();
        let failure: unknown;
        try {
            await bounded(client.fetch(`https://127.0.0.1:${mismatch.port}/`), "ALPN-mismatching request");
        } catch (err) {
            failure = err;
        } finally {
            await client.close();
        }
        expect(failure).toBeInstanceOf(ProtocolError);
        const protocolError = failure as ProtocolError;
        expect(protocolError.kind).toBe("ProtocolError");
        expect(protocolError.offeredProtocols).toEqual(["h2", "http/1.1"]);
        expect(protocolError.selectedProtocol).toBeUndefined();
        // Cause chain kept: the typed TLS handshake error and its alert.
        expect(protocolError.cause).toBeInstanceOf(TlsHandshakeError);
        expect((protocolError.cause as TlsHandshakeError).receivedAlert?.description).toBe(120);
    });

    it("a decode_error (50) alert is NOT an ALPN failure and stays a generic FetchError", async () => {
        const client = makeClient();
        let failure: unknown;
        try {
            await bounded(client.fetch(`https://127.0.0.1:${decodeError.port}/`), "decode_error request");
        } catch (err) {
            failure = err;
        } finally {
            await client.close();
        }
        expect(failure).toBeInstanceOf(FetchError);
        expect(failure).not.toBeInstanceOf(ProtocolError);
        expect((failure as FetchError).cause).toBeInstanceOf(TlsHandshakeError);
        expect(((failure as FetchError).cause as TlsHandshakeError).receivedAlert?.description).toBe(50);
    });
});
