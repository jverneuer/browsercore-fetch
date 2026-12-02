/**
 * Wire-level proof that the two chrome-158 forwards reach the ClientHello.
 *
 * `profileToTlsConfig` (fetch #123) added `tls.opaqueExtensions` (hex body →
 * `Uint8Array`) and `tls.greaseSignatureAlgorithms`. The unit rows in
 * profile.test.ts pin the config object; this file pins the BYTES: a real
 * loopback `node:tls` TLS 1.3 server behind a raw-bytes tap on the client's
 * first flight, with the real node:crypto-backed CryptoProvider — no mocks at
 * the TLS seam.
 *
 * The tap is a `net.createServer` that pipes to the `tls.createServer`: it
 * records every chunk the client sends before forwarding it, so the captured
 * bytes are exactly what left the client. The ClientHello is parsed with a
 * small reader written here (handshake record → handshake header → extension
 * vector); no dependency was added for it.
 *
 * Chrome 158 leads its signature_algorithms list with a per-connection GREASE
 * value (RFC 8701 §2), then mldsa44/65/87 (0x0904/0x0905/0x0906), then the
 * eight schemes chrome-140 already sends. Its seventeenth extension is
 * trust_anchors (0xca34), 186 bytes. chrome-140 has neither — the tap proves
 * the same code path emits neither.
 */

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
    connect as netConnect,
    createServer as createNetServer,
    type Server as NetServer,
    type Socket as NetSocket,
} from "node:net";
import { createServer as createTlsServer, type Server as TlsServer } from "node:tls";
import type { DnsResolver, IPAddress, Net, Socket } from "@browsercore/contracts";
import { SIGNATURE_SCHEME_CODES } from "@browsercore/tls";
import { ChromeProfiles, type ProfileId } from "@browsercore/profiles";
import { createClient, type FetchClient } from "../src/index.js";
import { createNodeCryptoProvider } from "./helpers/node-crypto.js";
import { compression } from "./helpers/test-compression.js";
import { stubEvents } from "./helpers/test-platform.js";

/** IANA ExtensionType `trust_anchors` (BoringSSL provisional, Chrome 158). */
const EXTENSION_TRUST_ANCHORS = 0xca34;
/** IANA ExtensionType `signature_algorithms`. */
const EXTENSION_SIGNATURE_ALGORITHMS = 13;

const FIXTURES = fileURLToPath(new URL("./fixtures/certs/self-signed/", import.meta.url));

// ---------------------------------------------------------------------------
// Byte reader + ClientHello parser (test-local, no dependency)
// ---------------------------------------------------------------------------

class ByteReader {
    private offset = 0;

    public constructor(private readonly bytes: Uint8Array) {}

    public get remaining(): number {
        return this.bytes.length - this.offset;
    }

    public readByte(): number {
        const value = this.bytes[this.offset];
        if (value === undefined) {
            throw new Error("truncated ClientHello: byte past end");
        }
        this.offset += 1;
        return value;
    }

    public readUInt16(): number {
        return (this.readByte() << 8) | this.readByte();
    }

    public readUInt24(): number {
        return (this.readByte() << 16) | (this.readByte() << 8) | this.readByte();
    }

    public readBytes(length: number): Uint8Array {
        if (length < 0 || this.offset + length > this.bytes.length) {
            throw new Error(`truncated ClientHello: wanted ${length} bytes at ${this.offset}`);
        }
        const out = this.bytes.subarray(this.offset, this.offset + length);
        this.offset += length;
        return out;
    }
}

interface WireExtension {
    readonly type: number;
    readonly body: Uint8Array;
}

/**
 * Parse the FIRST handshake record of a client flight and return its
 * ClientHello extension vector (type + body, wire order).
 */
function parseClientHelloExtensions(flight: Uint8Array): readonly WireExtension[] {
    const record = new ByteReader(flight);
    const contentType = record.readByte();
    if (contentType !== 0x16) {
        throw new Error(
            `expected a TLS handshake record (0x16), got 0x${(contentType ?? 0).toString(16)}`,
        );
    }
    record.readUInt16(); // legacy record version
    const recordLength = record.readUInt16();
    const handshakeMessages = record.readBytes(recordLength);

    const messages = new ByteReader(handshakeMessages);
    const handshakeType = messages.readByte();
    if (handshakeType !== 0x01) {
        throw new Error(
            `expected a ClientHello handshake (0x01), got 0x${(handshakeType ?? 0).toString(16)}`,
        );
    }
    const helloLength = messages.readUInt24();
    const hello = messages.readBytes(helloLength);

    const body = new ByteReader(hello);
    body.readUInt16(); // client_version
    body.readBytes(32); // random
    body.readBytes(body.readByte()); // session_id
    body.readBytes(body.readUInt16()); // cipher_suites
    body.readBytes(body.readByte()); // compression_methods
    const extensionsLength = body.readUInt16();
    const extensionBytes = body.readBytes(extensionsLength);

    const extensions = new ByteReader(extensionBytes);
    const parsed: WireExtension[] = [];
    while (extensions.remaining > 0) {
        const type = extensions.readUInt16();
        const length = extensions.readUInt16();
        parsed.push({ type, body: extensions.readBytes(length) });
    }
    return parsed;
}

function findExtension(
    extensions: readonly WireExtension[],
    type: number,
): WireExtension | undefined {
    return extensions.find((extension) => extension.type === type);
}

/** The uint16 codes of a `signature_algorithms` extension body. */
function signatureAlgorithmCodes(body: Uint8Array): readonly number[] {
    const reader = new ByteReader(body);
    const list = reader.readBytes(reader.readUInt16());
    const pairs = new ByteReader(list);
    const codes: number[] = [];
    while (pairs.remaining > 0) {
        codes.push(pairs.readUInt16());
    }
    return codes;
}

/** RFC 8701 §2 GREASE pattern: 0x0a0a..0xfafa, high byte === low byte. */
function isGreaseValue(value: number): boolean {
    return value >= 0x0a0a && value >> 8 === (value & 0xff);
}

// ---------------------------------------------------------------------------
// Loopback topology: raw tap → real node:tls server
// ---------------------------------------------------------------------------

let tlsServer: TlsServer;
let tap: NetServer;
let tapPort = 0;
const clientFlights: Buffer[][] = [];
/**
 * Every socket the topology owns, for teardown. Node 26 in this build has no
 * `Server.closeAllConnections`, and a pooled TLS connection is not always
 * destroyed promptly by `client.close()`, so both servers would otherwise
 * keep an open connection and their `close()` callbacks never fire.
 */
const openSockets = new Set<NetSocket>();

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

beforeAll(async () => {
    const key = readFileSync(`${FIXTURES}leaf-key.pem`);
    const cert = readFileSync(`${FIXTURES}leaf.pem`);
    tlsServer = createTlsServer({ key, cert, ALPNProtocols: ["http/1.1"] }, (socket) => {
        // Tracked too: this build has no `closeAllConnections`, and a pooled
        // client socket that is half-closed leaves the server side in its
        // connection table, so teardown destroys both ends explicitly.
        openSockets.add(socket);
        socket.on("close", () => openSockets.delete(socket));
        socket.write("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
        socket.end();
    });
    await new Promise<void>((resolve) => tlsServer.listen(0, "127.0.0.1", resolve));
    const tlsPort = (tlsServer.address() as { port: number }).port;

    // The tap: accept the client, record its bytes, forward to the TLS server.
    // Forwarding is written out rather than `pipe`d: a bidirectional pipe holds
    // the client socket half-open after the TLS close_notify/FIN exchange, so
    // the tap server never reaches zero connections and close() would hang.
    tap = createNetServer((client) => {
        const chunks: Buffer[] = [];
        clientFlights.push(chunks);
        openSockets.add(client);
        client.on("close", () => openSockets.delete(client));
        const upstream = netConnect({ host: "127.0.0.1", port: tlsPort });
        openSockets.add(upstream);
        upstream.on("close", () => openSockets.delete(upstream));
        client.on("data", (chunk: Buffer) => {
            chunks.push(Buffer.from(chunk));
            upstream.write(chunk);
        });
        upstream.on("data", (chunk: Buffer) => {
            client.write(chunk);
        });
        client.on("end", () => upstream.end());
        upstream.on("end", () => client.end());
        client.on("error", () => upstream.destroy());
        upstream.on("error", () => client.destroy());
    });
    await new Promise<void>((resolve) => tap.listen(0, "127.0.0.1", resolve));
    tapPort = (tap.address() as { port: number }).port;
});

afterAll(async () => {
    // Destroy both sides of every proxied connection, then let each server
    // finish its own close.
    for (const socket of [...openSockets]) {
        socket.destroy();
    }
    await new Promise((resolve) => setTimeout(resolve, 25));
    await new Promise<void>((resolve) => tap.close(() => resolve()));
    await new Promise<void>((resolve) => tlsServer.close(() => resolve()));
});

function makeClient(profile: ProfileId): FetchClient {
    return createClient({
        net: nodeNet,
        dns: loopbackDns,
        events: stubEvents(),
        crypto: createNodeCryptoProvider(),
        compression,
        profile,
        // The fixtures are self-signed; the certificate path is not under test.
        tls: { certificateVerification: "none" },
    });
}

/** One GET over a fresh client; resolves with the captured first-flight bytes. */
async function fetchAndTap(profile: ProfileId): Promise<{ status: number; flight: Uint8Array }> {
    const index = clientFlights.length;
    const client = makeClient(profile);
    try {
        const response = await client.fetch(`https://127.0.0.1:${tapPort}/`);
        return { status: response.status, flight: new Uint8Array(Buffer.concat(clientFlights[index] ?? [])) };
    } finally {
        await client.close();
    }
}

describe("chrome-158 ClientHello on the wire (#123)", () => {
    it("carries trust_anchors (0xca34) with exactly the profile's 186-byte body", async () => {
        const profile = ChromeProfiles.chrome158;
        const hex = profile.tls.opaqueExtensions?.[0]?.body ?? "";
        const expectedBody = new Uint8Array(Buffer.from(hex, "hex"));
        expect(expectedBody).toHaveLength(186);

        const { status, flight } = await fetchAndTap(profile.id);
        expect(status).toBe(200); // the handshake completed

        const extensions = parseClientHelloExtensions(flight);
        const trustAnchors = findExtension(extensions, EXTENSION_TRUST_ANCHORS);
        expect(trustAnchors).toBeDefined();
        expect(trustAnchors?.body).toHaveLength(186);
        expect(trustAnchors?.body).toEqual(expectedBody);
    });

    it("heads signature_algorithms with a GREASE value, then 0904 0905 0906, then the profile's schemes", async () => {
        const profile = ChromeProfiles.chrome158;
        const { status, flight } = await fetchAndTap(profile.id);
        expect(status).toBe(200);

        const extensions = parseClientHelloExtensions(flight);
        const signatureAlgorithms = findExtension(extensions, EXTENSION_SIGNATURE_ALGORITHMS);
        expect(signatureAlgorithms).toBeDefined();
        const codes = signatureAlgorithmCodes(signatureAlgorithms?.body ?? new Uint8Array());

        // Exactly one entry more than the profile declares: the GREASE head.
        expect(codes).toHaveLength(profile.tls.signatureAlgorithms.length + 1);
        // Entry 0 is the per-connection GREASE value (randomized; any 0x?a?a).
        expect(isGreaseValue(codes[0] as number)).toBe(true);
        // Entries 1..3 are ML-DSA 44/65/87 — the three schemes chrome-140 lacks.
        expect(codes.slice(1, 4)).toEqual([0x0904, 0x0905, 0x0906]);
        // The remainder keeps the profile's declared order verbatim (all 11
        // names, starting with mldsa44).
        const declared = profile.tls.signatureAlgorithms.map(
            (name) => SIGNATURE_SCHEME_CODES[name] as number,
        );
        expect(codes.slice(1)).toEqual(declared);
    });

    it("emits signature_algorithms BEFORE trust_anchors (the extensionOrder positions)", async () => {
        const { status, flight } = await fetchAndTap(ChromeProfiles.chrome158.id);
        expect(status).toBe(200);
        const types = parseClientHelloExtensions(flight).map((extension) => extension.type);
        // Both present, in extensionOrder order (13 before 0xca34); the GREASE
        // leading extension the builder prepends sits ahead of both.
        expect(types.indexOf(EXTENSION_SIGNATURE_ALGORITHMS)).toBeGreaterThanOrEqual(0);
        expect(types.indexOf(EXTENSION_TRUST_ANCHORS)).toBeGreaterThan(
            types.indexOf(EXTENSION_SIGNATURE_ALGORITHMS),
        );
    });
});

describe("chrome-140 ClientHello on the wire — the same path emits neither field", () => {
    it("has NO 0xca34 extension and NO GREASE head in signature_algorithms", async () => {
        const profile = ChromeProfiles.chrome140;
        const { status, flight } = await fetchAndTap(profile.id);
        expect(status).toBe(200);

        const extensions = parseClientHelloExtensions(flight);
        expect(findExtension(extensions, EXTENSION_TRUST_ANCHORS)).toBeUndefined();

        const signatureAlgorithms = findExtension(extensions, EXTENSION_SIGNATURE_ALGORITHMS);
        expect(signatureAlgorithms).toBeDefined();
        const codes = signatureAlgorithmCodes(signatureAlgorithms?.body ?? new Uint8Array());
        expect(codes[0] === undefined || isGreaseValue(codes[0])).toBe(false);
        expect(codes).toEqual(
            profile.tls.signatureAlgorithms.map((name) => SIGNATURE_SCHEME_CODES[name] as number),
        );
    });
});
