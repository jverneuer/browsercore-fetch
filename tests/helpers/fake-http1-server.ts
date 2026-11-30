/**
 * In-memory HTTP/1.1 pair for the stale-connection-resend tests.
 *
 * Same model as pool-server-close.test.ts's local harness (PairedTransport +
 * FakeHttpServer): the CLIENT side of the pair is what the pool tracks, so
 * "the server closed the socket" is a remote close on the client side — state
 * flips to closed/remote_close and the `close` event fires, the surface a
 * real TcpTransport exposes when the peer FINs.
 *
 * Two additions the resend tests need:
 *   - both sides record the raw bytes written/received, so a test can assert
 *     a resent request is BYTE-IDENTICAL to the failed attempt's bytes;
 *   - a handler may return `{ rawBytes }` to put arbitrary (e.g. partial)
 *     response bytes on the wire — a complete-header truncation or a partial
 *     header block cannot be expressed as a parsed FakeResponse.
 */

import { EventEmitter } from "node:events";
import type { Transport, TransportId, TransportState } from "@browsercore/transport";
import { createClient, type FetchClientOptions } from "../../src/client.js";
import { stubEvents } from "./test-platform.js";

/** The closed variant of `TransportState` — source of the close-reason union. */
type ClosedTransportState = Extract<TransportState, { state: "closed" }>;

/**
 * One side of an in-memory connection. `writtenChunks` logs every write in
 * order — the byte-identical resend assertion reads it.
 */
export class PairedTransport extends EventEmitter implements Transport {
    public readonly id: TransportId;
    /** Every chunk this side wrote, in order (the resend-identical-bytes log). */
    public readonly writtenChunks: Uint8Array[] = [];
    private stateValue: TransportState = { state: "open" };
    private peer: PairedTransport | undefined;
    private readonly buffer: number[] = [];
    private pendingRead: ((data: Uint8Array) => void) | undefined;
    private pendingReadReject: ((err: Error) => void) | undefined;

    private constructor(id: string) {
        super();
        this.id = id as TransportId;
    }

    public static pair(): { readonly client: PairedTransport; readonly server: PairedTransport } {
        const client = new PairedTransport("client");
        const server = new PairedTransport("server");
        client.peer = server;
        server.peer = client;
        return { client, server };
    }

    public get state(): TransportState {
        return this.stateValue;
    }

    public write(data: Uint8Array): Promise<void> {
        if (this.stateValue.state !== "open") {
            return Promise.reject(new Error(`transport ${this.id} is closed`));
        }
        this.writtenChunks.push(data);
        this.peer?.deliver(data);
        return Promise.resolve();
    }

    public read(): Promise<Uint8Array> {
        if (this.stateValue.state !== "open") {
            return Promise.reject(new Error(`transport ${this.id} is closed`));
        }
        if (this.buffer.length > 0) {
            const data = Uint8Array.from(this.buffer);
            this.buffer.length = 0;
            return Promise.resolve(data);
        }
        return new Promise((resolve, reject) => {
            this.pendingRead = resolve;
            this.pendingReadReject = reject;
        });
    }

    /** Client-initiated graceful close: self closes with client_close; the peer observes a remote close. */
    public close(): Promise<void> {
        this.closeAs({ kind: "client_close" }, true);
        this.peer?.closeAs({ kind: "remote_close" }, true);
        return Promise.resolve();
    }

    /**
     * The PEER closed the socket (server-side close): both ends end up closed
     * with a remote_close reason and the `close` event fires on both — the
     * event the pool's transport watcher subscribes to on the client side.
     */
    public remoteClose(): void {
        this.closeAs({ kind: "remote_close" }, true);
        this.peer?.closeAs({ kind: "remote_close" }, true);
    }

    /** Transition to closed; optionally reject a pending read and emit `close`. */
    private closeAs(reason: ClosedTransportState["reason"], evented: boolean): void {
        if (this.stateValue.state === "closed") {
            return;
        }
        this.stateValue = { state: "closed", reason };
        if (this.pendingReadReject !== undefined) {
            const reject = this.pendingReadReject;
            this.pendingRead = undefined;
            this.pendingReadReject = undefined;
            reject(new Error("remote closed the connection"));
        }
        if (evented) {
            this.emit("close", false);
        }
    }

    /** Deliver bytes written by the peer (same model as pool-server-close.test.ts). */
    private deliver(data: Uint8Array): void {
        for (let i = 0; i < data.length; i++) {
            this.buffer.push(data[i] ?? 0);
        }
        const buffered = Uint8Array.from(this.buffer);
        // Always clear: stale bytes must not be replayed on the next delivery
        // over a reused keep-alive connection.
        this.buffer.length = 0;
        const pending = this.pendingRead;
        if (pending !== undefined) {
            this.pendingRead = undefined;
            this.pendingReadReject = undefined;
        }
        queueMicrotask(() => {
            this.emit("data", buffered);
            if (pending !== undefined) {
                pending(data);
            }
        });
    }
}

/** Parsed HTTP/1.1 request the fake server hands to its handler. */
export interface FakeRequest {
    readonly method: string;
    readonly url: string;
    readonly headers: ReadonlyMap<string, string>;
    readonly body: Uint8Array;
}

/** A complete HTTP/1.1 response the fake server serializes. */
export interface FakeResponse {
    readonly status: number;
    readonly statusText?: string;
    readonly headers?: Readonly<Record<string, string>>;
    readonly body?: Uint8Array | string;
}

/**
 * What a handler can put on the wire: a complete response (serialized with
 * content-length framing), literal raw bytes (partial headers, short bodies —
 * anything a parsed response cannot express), or `undefined` to withhold the
 * response entirely (the request stays unanswered so the test can drop the
 * connection at a controlled moment).
 */
export type HandlerOutcome = FakeResponse | { readonly rawBytes: Uint8Array } | undefined;

export type FakeHandler = (req: FakeRequest) => HandlerOutcome;

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
    const out = new Uint8Array(a.length + b.length);
    out.set(a, 0);
    out.set(b, a.length);
    return out;
}

function findHeaderEnd(buf: Uint8Array): number {
    for (let i = 0; i + 3 < buf.length; i++) {
        if (buf[i] === 0x0d && buf[i + 1] === 0x0a && buf[i + 2] === 0x0d && buf[i + 3] === 0x0a) {
            return i;
        }
    }
    return -1;
}

function decodeAscii(buf: Uint8Array, start: number, end: number): string {
    let out = "";
    for (let i = start; i < end; i++) {
        out += String.fromCharCode(buf[i] ?? 0);
    }
    return out;
}

function tryParseRequest(buf: Uint8Array): { request: FakeRequest; consumed: number } | null {
    const headerEnd = findHeaderEnd(buf);
    if (headerEnd === -1) {
        return null;
    }
    const bodyStart = headerEnd + 4;
    const headerText = decodeAscii(buf, 0, headerEnd);
    const firstLineEnd = headerText.indexOf("\r\n");
    const requestLine = headerText.slice(0, firstLineEnd === -1 ? headerText.length : firstLineEnd);
    const parts = requestLine.split(" ");
    const headers = new Map<string, string>();
    for (const line of headerText.slice(firstLineEnd + 2).split("\r\n")) {
        const idx = line.indexOf(":");
        if (idx === -1) {
            continue;
        }
        headers.set(line.slice(0, idx).toLowerCase(), line.slice(idx + 1).trim());
    }
    const match = /(?:^|\n)content-length:\s*(\d+)\r?/i.exec(headerText);
    const cl = match?.[1];
    if (cl !== undefined) {
        const n = Number(cl);
        if (buf.length < bodyStart + n) {
            return null;
        }
        return {
            request: {
                method: parts[0] ?? "",
                url: parts[1] ?? "",
                headers,
                body: buf.slice(bodyStart, bodyStart + n),
            },
            consumed: bodyStart + n,
        };
    }
    return {
        request: { method: parts[0] ?? "", url: parts[1] ?? "", headers, body: new Uint8Array(0) },
        consumed: bodyStart,
    };
}

function serializeResponse(resp: FakeResponse): Uint8Array {
    const bodyBytes =
        resp.body === undefined
            ? new Uint8Array(0)
            : typeof resp.body === "string"
              ? new TextEncoder().encode(resp.body)
              : resp.body;
    const headers: Record<string, string> = { "content-length": String(bodyBytes.length) };
    if (resp.headers !== undefined) {
        for (const [k, v] of Object.entries(resp.headers)) {
            headers[k] = v;
        }
    }
    let text = `HTTP/1.1 ${resp.status} ${resp.statusText ?? ""}\r\n`;
    for (const [k, v] of Object.entries(headers)) {
        text += `${k}: ${v}\r\n`;
    }
    text += "\r\n";
    const headerBytes = new TextEncoder().encode(text);
    const out = new Uint8Array(headerBytes.length + bodyBytes.length);
    out.set(headerBytes, 0);
    out.set(bodyBytes, headerBytes.length);
    return out;
}

/** Server side of one pooled connection: parses requests, answers via the handler. */
export class FakeHttp1Server {
    private buffer: Uint8Array = new Uint8Array(0);
    private readonly wakeups: Array<() => void> = [];
    private seenRequests = 0;
    private closed = false;
    /** Every raw byte the CLIENT wrote to this server, in order. */
    private readonly receivedChunks: Uint8Array[] = [];

    public constructor(
        private readonly transport: PairedTransport,
        private readonly handler: FakeHandler,
    ) {
        transport.on("data", (chunk: Uint8Array) => {
            this.receivedChunks.push(chunk);
            this.buffer = concat(this.buffer, chunk);
            this.wakeAll();
        });
        transport.on("close", () => {
            this.closed = true;
            this.wakeAll();
        });
        void this.loop();
    }

    /** All received bytes joined — for whole-request byte comparisons. */
    public receivedBytes(): Uint8Array {
        let total = 0;
        for (const chunk of this.receivedChunks) {
            total += chunk.length;
        }
        const out = new Uint8Array(total);
        let offset = 0;
        for (const chunk of this.receivedChunks) {
            out.set(chunk, offset);
            offset += chunk.length;
        }
        return out;
    }

    /** Resolves once `count` requests have arrived on the wire. */
    public waitForRequests(count: number): Promise<void> {
        return new Promise((resolve) => {
            const tryResolve = (): void => {
                if (this.seenRequests >= count) {
                    resolve();
                    return;
                }
                // Not satisfied yet — re-register so the next wake re-checks.
                this.wakeups.push(tryResolve);
            };
            tryResolve();
        });
    }

    private wakeAll(): void {
        for (const wake of this.wakeups.splice(0)) {
            wake();
        }
    }

    private async loop(): Promise<void> {
        for (;;) {
            const req = await this.nextRequest();
            if (req === undefined) {
                return;
            }
            this.seenRequests += 1;
            this.wakeAll();
            const resp = this.handler(req);
            if (resp === undefined) {
                // Withhold the response — the request hangs unanswered so the
                // test can drop the connection at a controlled moment.
                return;
            }
            try {
                const bytes = "rawBytes" in resp ? resp.rawBytes : serializeResponse(resp);
                await this.transport.write(bytes);
            } catch {
                // Connection closed mid-write (test tore it down).
                return;
            }
        }
    }

    private nextRequest(): Promise<FakeRequest | undefined> {
        return new Promise((resolve) => {
            const tryResolve = (): void => {
                const parsed = tryParseRequest(this.buffer);
                if (parsed !== null) {
                    this.buffer = this.buffer.slice(parsed.consumed);
                    resolve(parsed.request);
                    return;
                }
                if (this.closed) {
                    resolve(undefined);
                }
            };
            tryResolve();
            this.wakeups.push(() => {
                tryResolve();
            });
        });
    }
}

/** A minimal 200 response for happy-path handlers. */
export function okResponse(): FakeResponse {
    return { status: 200, statusText: "OK", body: "ok" };
}

/**
 * A client-level harness: fetch client over PairedTransport fake servers.
 * The client builds its own pool over the transportFactory seam — every dial
 * serves `handler` on a fresh in-memory pair.
 */
export interface Http1Harness {
    readonly client: ReturnType<typeof createClient>;
    readonly events: ReturnType<typeof stubEvents>;
    /** Host:port pairs dialed, in order — dial counts assert resend behaviour. */
    readonly dials: Array<{ host: string; port: number }>;
    /** The client side of each dialed connection (drop these to kill it). */
    readonly clientTransports: PairedTransport[];
    /** The fake server bound to each dialed connection. */
    readonly servers: FakeHttp1Server[];
}

/** Build a client harness whose every dial serves `handler` on a fresh pair. */
export function makeHttp1Harness(handler: FakeHandler, clientOptions?: FetchClientOptions): Http1Harness {
    const events = stubEvents();
    const dials: Array<{ host: string; port: number }> = [];
    const clientTransports: PairedTransport[] = [];
    const servers: FakeHttp1Server[] = [];
    const client = createClient({
        events,
        // The harness speaks plaintext HTTP over the transportFactory seam;
        // certificate verification is out of scope for every consumer.
        tls: { certificateVerification: "none" },
        ...clientOptions,
        transportFactory: (host: string, port: number): Transport => {
            dials.push({ host, port });
            const pair = PairedTransport.pair();
            servers.push(new FakeHttp1Server(pair.server, handler));
            clientTransports.push(pair.client);
            return pair.client;
        },
    });
    return { client, events, dials, clientTransports, servers };
}

/**
 * Let every pending microtask and one macrotask settle before asserting —
 * the same flush pool-server-close.test.ts uses so evented evictions and
 * protocol-layer read registrations are processed.
 */
export function settle(): Promise<void> {
    return new Promise((resolve) => setTimeout(resolve, 0));
}
