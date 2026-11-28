/**
 * TLS → Transport adapter for @browsercore/fetch.
 *
 * The HTTP layers (http1, http2) speak to a {@link Transport} — a reliable,
 * ordered byte stream. Once TLS terminates the wire, the decrypted record stream
 * IS that byte stream, but {@link TlsConnection} exposes a different shape
 * (`ApplicationData` reads, `TlsState` lifecycle, branded `TlsSessionId`). This
 * adapter bridges the two without forcing casts: it generates its own
 * {@link TransportId}, maps TLS states to transport states via an exhaustive
 * switch, and forwards the decrypted payloads as plain `Uint8Array` chunks.
 *
 * ## Architecture: one adapter, two consumption modes
 *
 * WHY this adapter now pumps: @browsercore/http1 is PUSH-driven — its
 * `Http1ConnectionImpl` attaches a single `transport.on("data", …)` listener at
 * construction and never calls `transport.read()`; @browsercore/http2 is
 * PULL-driven — it awaits `transport.read()` and never subscribes to `"data"`.
 * {@link TcpTransport} supports both consumption modes on one stream (every
 * socket chunk is broadcast to `"data"` listeners and is simultaneously
 * available to `read()` callers), and the decrypted TLS record stream must do
 * the same — otherwise an https origin whose ALPN selects http/1.1 (or offers
 * no ALPN) writes its request into a transport that never delivers the
 * response, and the request hangs until the pool timeout. The adapter therefore
 * mirrors TcpTransport's dual delivery:
 *
 * - **PULL mode** (no `"data"` listener has ever been attached): `read()` is a
 *   straight passthrough to `tls.read()` and the adapter never reads on its
 *   own — the HTTP/2 path stays byte-for-byte behaviourally identical.
 * - **PUSH mode** (first `"data"` listener attached): a single pump loop owns
 *   `tls.read()` exclusively and emits every decrypted payload as a `"data"`
 *   event, in order, exactly once. `read()` callers in this mode are served
 *   from the adapter's own queue/waiters, never by racing the pump.
 *
 * ## Private event bus
 *
 * The adapter satisfies the {@link Transport} surface via a **private**
 * runtime-independent internal emitter ({@link InternalEventEmitter}, no
 * `node:events` dependency). It deliberately does NOT re-use the shared, injected
 * `EventProvider` bus. Re-using the shared bus caused an event-forwarding loop:
 * TLS emits `"error"` on the shared bus → the adapter's own `on("error")`
 * listener fires → the adapter calls `this.emit("error", …)` → the listener
 * fires again → stack overflow. With a private emitter, close/error forwarded
 * from the TLS connection land on the adapter's own bus and are observed only
 * by HTTP-layer listeners, never re-broadcast to the shared bus.
 */

import { InternalEventEmitter } from "./internal-emitter.js";
import type { CloseReason as TlsCloseReasonType, TlsConnection, TlsState } from "@browsercore/tls";
import type { CloseReason, Transport, TransportId, TransportState } from "@browsercore/transport";
import { FetchError } from "./errors.js";
import { assertNever, createId } from "./utils.js";

/**
 * A decrypted chunk held for the `read()` path, plus whether it has already
 * been broadcast to `"data"` listeners. The two flags distinguish the two
 * reasons a chunk can sit in the queue:
 *
 * - `broadcast: false` — the pump read it while no `"data"` listener existed
 *   (the pump was stopping); it must be emitted to a re-attached listener
 *   BEFORE any newly read payload, in order.
 * - `broadcast: true` — already emitted; kept only so a `read()` caller in
 *   push mode can still consume it (TcpTransport buffers the same chunk for a
 *   later `read()` when no pending read exists at delivery time).
 */
interface BufferedChunk {
    readonly chunk: Uint8Array;
    broadcast: boolean;
}

/** A `read()` caller waiting for the pump to deliver the next chunk. */
interface ReadWaiter {
    readonly resolve: (chunk: Uint8Array) => void;
    readonly reject: (cause: unknown) => void;
}

/**
 * Adapt a {@link TlsConnection} to the {@link Transport} interface the HTTP
 * layers expect. The adapter owns a private event bus (see file header) and a
 * single-reader pump so that both the push-driven (http1) and pull-driven
 * (http2) consumption modes receive every decrypted record exactly once, in
 * order.
 */
export class TlsTransportAdapter implements Transport {
    public readonly id: TransportId;
    private readonly internalEmitter = new InternalEventEmitter();
    private readonly tls: TlsConnection;

    /**
     * Chunks awaiting a `read()` caller, in stream order. WHY one deque with a
     * broadcast flag instead of two queues: retained-but-unbroadcast chunks
     * must precede already-broadcast reader copies both for listener delivery
     * (flush on pump start) and for reader delivery (`read()` serves the
     * oldest bytes first) — a single ordered deque is the only shape that
     * keeps both orders globally consistent.
     */
    private readonly pendingChunks: BufferedChunk[] = [];

    /** `read()` callers waiting for the pump in push mode. */
    private readonly readWaiters: ReadWaiter[] = [];

    /**
     * Settle signals (never-rejecting promises) of in-flight passthrough
     * `tls.read()` calls started by `read()` in pull mode. WHY tracked: the
     * pump must never race a pull-mode caller for `tls.read()` — two
     * concurrent reads on one TlsConnection corrupt record framing (both loops
     * consume from the same transport stream and reassign the shared read
     * buffer). The pump serializes behind every tracked read before issuing
     * its own.
     */
    private readonly passthroughReads = new Set<Promise<unknown>>();

    /** True while the pump loop is alive (set synchronously before its first await). */
    private pumpRunning = false;

    /**
     * True once a pump read() has rejected. WHY permanent: a rejected TLS read
     * means the record stream is broken mid-framing (decrypt failure, remote
     * close mid-record, invalid record type) — the byte offset into the stream
     * is unknown, so re-pumping could only deliver corrupt frames. The pump
     * never restarts on its own; buffered chunks stay available to `read()`.
     */
    private pumpDead = false;

    /**
     * True once a terminal outcome ("close" or "error") has reached adapter
     * listeners. WHY: a `tls.read()` rejection can occur WITHOUT the TLS
     * connection emitting "error"/"close" (e.g. the underlying transport dies
     * mid-record — the TLS read chain rejects but never transitions state or
     * emits), so the pump must emit "error" itself; when a forwarded event
     * arrives afterwards (or the pump failure follows an already-forwarded
     * one), this flag suppresses the duplicate so listeners observe exactly
     * one terminal outcome.
     */
    private terminalDelivered = false;

    public constructor(tls: TlsConnection) {
        this.id = createId("tls") as TransportId;
        this.tls = tls;
        // Forward close/error from the TLS connection onto the adapter's
        // PRIVATE emitter — never the shared injected bus. The terminal flag
        // deduplicates against the pump's own failure emission (see field doc).
        this.tls.on("close", () => {
            this.terminalDelivered = true;
            // Wake pending read() callers before announcing the close —
            // TcpTransport's close handler rejects the pending read first too,
            // so no consumer is left hanging on a dead stream.
            this.rejectReadWaiters(new FetchError("TLS transport closed while a read was pending"));
            this.internalEmitter.emit("close", false);
        });
        this.tls.on("error", (err: unknown) => {
            // Exactly one terminal "error" ever reaches listeners: the first
            // of {forwarded TLS error, pump read failure} wins, the second is
            // suppressed.
            if (this.terminalDelivered) {
                return;
            }
            this.terminalDelivered = true;
            this.internalEmitter.emit("error", err);
            this.rejectReadWaiters(err);
        });
    }

    // -------------------------------------------------------------------------
    // EventProvider delegation — backed by the private internal emitter, NOT
    // the shared injected bus, to prevent the close/error forwarding loop.
    // -------------------------------------------------------------------------

    public on(event: string, listener: (...args: unknown[]) => void): void {
        this.attach(event, listener, false);
    }

    public once(event: string, listener: (...args: unknown[]) => void): void {
        this.attach(event, listener, true);
    }

    public off(event: string, listener: (...args: unknown[]) => void): void {
        this.internalEmitter.off(event, listener);
    }

    public removeListener(event: string, listener: (...args: unknown[]) => void): void {
        this.internalEmitter.removeListener(event, listener);
    }

    public emit(event: string, ...args: unknown[]): boolean {
        return this.internalEmitter.emit(event, ...args);
    }

    public listenerCount(event: string): number {
        return this.internalEmitter.listenerCount(event);
    }

    public removeAllListeners(event?: string): void {
        // The internal emitter mirrors Node's distinction between
        // removeAllListeners() (removes all events) and
        // removeAllListeners(undefined). Pass the no-arg form through explicitly
        // so clearing all events works.
        if (event === undefined) {
            this.internalEmitter.removeAllListeners();
        } else {
            this.internalEmitter.removeAllListeners(event);
        }
    }

    /** Current lifecycle, projected from the underlying TLS state. */
    public get state(): TransportState {
        return tlsToTransportState(this.tls.state);
    }

    /** Encrypt and write application data through the TLS connection. */
    public write(data: Uint8Array): Promise<void> {
        return this.tls.write(data);
    }

    /**
     * Read the next decrypted record payload.
     *
     * Push mode (pump alive): served from the adapter's own queue/waiters —
     * never by calling `tls.read()` behind the pump's back. Pull mode: a
     * tracked passthrough, exactly the pre-pump behaviour.
     */
    public read(): Promise<Uint8Array> {
        const buffered = this.pendingChunks.shift();
        if (buffered !== undefined) {
            return Promise.resolve(buffered.chunk);
        }
        if (this.pumpRunning) {
            // Waiter, not a competing tls.read(): the pump is the only caller
            // of tls.read() while it runs, or bytes would be split/reordered
            // between the two paths.
            return new Promise<Uint8Array>((resolve, reject) => {
                this.readWaiters.push({ resolve, reject });
            });
        }
        return this.readPassthrough();
    }

    /**
     * Send close_notify and close the underlying TLS transport.
     *
     * The Transport contract passes the close reason (why the HTTP layer is
     * closing), but TlsConnection.close() initiates a deliberate close_notify
     * exchange that carries no application-level reason on the wire, so there
     * is nothing to forward. The parameter still exists because dropping it
     * would widen this method away from the Transport signature every caller
     * and test programs against.
     */
    public close(_reason?: CloseReason): Promise<void> {
        return this.tls.close();
    }

    // -------------------------------------------------------------------------
    // Pull-mode passthrough.
    // -------------------------------------------------------------------------

    /**
     * Passthrough read for pull mode: one `tls.read()`, payload returned
     * directly. The in-flight read is tracked via a never-rejecting settle
     * signal so a pump starting mid-flight serializes behind it instead of
     * racing it (a pull → push switch with a read pending must not lose or
     * duplicate anything: the pending caller keeps the record its own read
     * returns, the pump starts with its own).
     */
    private readPassthrough(): Promise<Uint8Array> {
        const inFlight = this.tls.read().then((record) => record.payload);
        // Never-rejecting settle signal: the pump awaits these to serialize
        // behind in-flight pull-mode reads without attaching rejection
        // handlers (a rejection here belongs to the passthrough caller, not
        // the pump). The boolean outcomes are meaningless — existence of the
        // settled promise is the signal.
        const settled = inFlight.then(
            () => true,
            () => false,
        );
        void settled.then(() => {
            this.passthroughReads.delete(settled);
            return true;
        });
        this.passthroughReads.add(settled);
        return inFlight;
    }

    // -------------------------------------------------------------------------
    // Push-mode pump.
    // -------------------------------------------------------------------------

    /**
     * Register a listener and start the pump on the 0 → 1 `"data"` listener
     * transition. The transition check happens BEFORE the attach (so the pump
     * sees the listener once started) — keeping it at the call site rather
     * than inside {@link maybeStartPump} keeps every branch reachable and the
     * flush contract below honest.
     */
    private attach(event: string, listener: (...args: unknown[]) => void, once: boolean): void {
        const startsPump = event === "data" && this.internalEmitter.listenerCount("data") === 0;
        if (once) {
            this.internalEmitter.once(event, listener);
        } else {
            this.internalEmitter.on(event, listener);
        }
        if (startsPump) {
            this.maybeStartPump();
        }
    }

    /**
     * Start the pump. Call only on the 0 → 1 `"data"` transition (see
     * {@link attach}) — the retention flush below marks chunks as broadcast,
     * which must only happen when at least one listener exists. Idempotent:
     * a re-attach while the pump is still draining its in-flight read never
     * starts a second pump. A dead pump never restarts (see {@link pumpDead});
     * attaching to a TLS connection that is not open (already closed, still
     * handshaking) neither starts the pump nor throws.
     */
    private maybeStartPump(): void {
        if (this.pumpRunning || this.pumpDead) {
            return;
        }
        if (this.tls.state.state !== "open") {
            return;
        }
        // Retained-but-undelivered bytes go to the new listener BEFORE any
        // newly read payload (stream order). Synchronous flush on purpose: no
        // read() caller can slip in between the attach and the flush and steal
        // an unbroadcast chunk from the listener.
        for (const entry of this.pendingChunks) {
            if (!entry.broadcast) {
                this.internalEmitter.emit("data", entry.chunk);
                entry.broadcast = true;
            }
        }
        // runPump is written never to reject (exhaustive internal catch); this
        // guard exists only so a throwing "error" listener inside the failure
        // path can never surface as an unhandled rejection.
        void this.runPump().catch(() => false);
    }

    /**
     * The single pump loop: the ONLY caller of `tls.read()` while it runs.
     * Each payload is broadcast exactly once; when the last `"data"` listener
     * disappears the loop exits after its in-flight read resolves and that
     * payload is retained for `read()` callers.
     */
    private async runPump(): Promise<void> {
        this.pumpRunning = true;
        try {
            // Serialize behind reads a pull-mode caller already started (see
            // passthroughReads): the pending caller keeps its record, the pump
            // begins with its own.
            for (const settled of Array.from(this.passthroughReads)) {
                // Sequential by necessity: each passthrough read must be fully
                // settled before the pump may touch tls.read(), or two readers
                // would consume the same record stream concurrently and tear
                // record framing apart.
                // eslint-disable-next-line no-await-in-loop
                await settled;
            }
            while (this.internalEmitter.listenerCount("data") > 0) {
                let payload: Uint8Array;
                try {
                    // Sequential by necessity: records must be read and
                    // delivered strictly in order — each iteration's delivery
                    // gates the next read.
                    // eslint-disable-next-line no-await-in-loop
                    const record = await this.tls.read();
                    payload = record.payload;
                } catch (cause) {
                    this.handlePumpFailure(cause);
                    return;
                }
                if (this.internalEmitter.listenerCount("data") === 0) {
                    // The last listener left while this read was in flight:
                    // the pump stops and the payload is kept for read()
                    // callers — never dropped, never broadcast to nobody.
                    this.pendingChunks.push({ chunk: payload, broadcast: false });
                    this.serveWaitersFromQueue();
                    return;
                }
                this.deliverFreshPayload(payload);
            }
        } catch (cause) {
            // Defensive: a throwing "data" listener surfaces here as a runPump
            // rejection; route it through the same single terminal outcome so
            // it can never become an unhandled rejection.
            this.handlePumpFailure(cause);
        } finally {
            this.pumpRunning = false;
        }
    }

    /**
     * Broadcast one freshly read payload. TcpTransport mirror: the chunk goes
     * to `"data"` listeners; a `read()` caller already waiting gets the same
     * chunk; with no waiter the chunk is queued so a later `read()` can still
     * consume it (never re-broadcast — the `broadcast: true` flag keeps the
     * pump-start flush from emitting it twice).
     */
    private deliverFreshPayload(payload: Uint8Array): void {
        this.internalEmitter.emit("data", payload);
        const waiter = this.readWaiters.shift();
        if (waiter !== undefined) {
            waiter.resolve(payload);
            return;
        }
        this.pendingChunks.push({ chunk: payload, broadcast: true });
    }

    /** Hand queued chunks to waiting `read()` callers (oldest first). */
    private serveWaitersFromQueue(): void {
        while (this.readWaiters.length > 0 && this.pendingChunks.length > 0) {
            const waiter = this.readWaiters.shift();
            const entry = this.pendingChunks.shift();
            // Both lengths were just checked; the guards only satisfy
            // noUncheckedIndexedAccess.
            if (waiter === undefined || entry === undefined) {
                break;
            }
            waiter.resolve(entry.chunk);
        }
    }

    /**
     * Terminal pump failure: stop for good, wake pending read() callers, and
     * deliver exactly one terminal "error" — suppressed when a forwarded
     * "close"/"error" already reached listeners (or arrives later; the
     * constructor's forwarding checks the same flag).
     */
    private handlePumpFailure(cause: unknown): void {
        this.pumpDead = true;
        if (!this.terminalDelivered) {
            this.terminalDelivered = true;
            this.internalEmitter.emit("error", cause);
        }
        this.rejectReadWaiters(cause);
    }

    /** Reject every pending push-mode read() (close or failure path). */
    private rejectReadWaiters(cause: unknown): void {
        const waiters = this.readWaiters.splice(0);
        for (const waiter of waiters) {
            waiter.reject(cause);
        }
    }
}

/**
 * Build a {@link Transport} backed by an established {@link TlsConnection}.
 *
 * The adapter owns a private event bus, so no {@link EventProvider} is needed
 * here — close/error forwarded from the TLS connection are delivered to HTTP
 * listeners without ever touching the shared injected bus.
 */
export function adaptTlsToTransport(tls: TlsConnection): Transport {
    return new TlsTransportAdapter(tls);
}

/** Project a {@link TlsState} onto a {@link TransportState} (exhaustive). */
function tlsToTransportState(s: TlsState): TransportState {
    switch (s.state) {
        case "connecting":
        case "handshaking":
            return { state: "connecting" };
        case "open":
            return { state: "open" };
        case "closed":
            return { state: "closed", reason: tlsCloseReasonToTransport(s.reason) };
        default:
            return assertNever(s);
    }
}

/** Map a TLS {@link TlsCloseReasonType} onto a transport {@link CloseReason}. */
function tlsCloseReasonToTransport(reason: TlsCloseReasonType): CloseReason {
    switch (reason.kind) {
        case "close_notify":
            return { kind: "client_close" };
        case "transport_closed":
            return { kind: "remote_close" };
        case "timeout":
            return { kind: "timeout", afterMs: reason.afterMs };
        case "error":
            return { kind: "error", error: reason.error };
        default:
            return assertNever(reason);
    }
}
