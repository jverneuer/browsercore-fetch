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
 * ## Terminal event contract
 *
 * The adapter's terminal sequence on its private bus mirrors a TCP socket's
 * (TcpTransport always ends with `emit("close", hadError)`):
 *
 * - `"error"` is emitted **at most once** — the first of {a forwarded TLS
 *   `"error"`, a pump read failure} wins, everything later is suppressed.
 * - `"close"` is emitted **exactly once, always last**, so push consumers
 *   (HTTP/1.1 listens for `"data"`/`"close"` only — it never hears `"error"`)
 *   and the connection pool reliably observe the end of the stream. The pump's
 *   own failure emits `"error"` (unless a forwarded `"error"` already
 *   delivered the failure) and then always its own `"close"` with
 *   `hadError = true` — this is what unblocks an HTTP/1.1 request that is
 *   still waiting for its response when the TLS connection dies silently
 *   (a `tls.read()` rejection does NOT make the TLS connection emit anything;
 *   see the terminal-state machine below). A `"close"` forwarded by the TLS
 *   connection after the pump-failure pair is suppressed as a duplicate — in
 *   real stacks a forwarded close often follows the failure (server FIN after
 *   a fatal alert), which is exactly the TcpTransport shape; the adapter's
 *   sequence is complete by then, so the forwarded event is the duplicate.
 * - A `"close"` forwarded FIRST (local `close()`, clean peer close) is the one
 *   `"close"`; a pump rejection afterwards emits nothing further.
 *
 * The sequence is enforced by an explicit three-state machine ({@link
 * AdapterTerminal}: open → errored? → closed) — invalid sequences (two
 * errors, two closes, close-before-error ordering) are unrepresentable.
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
 * Terminal lifecycle of the adapter's event surface (see the file-header
 * contract). The discriminator makes every invalid sequence unrepresentable:
 * `"error"` can only ever be emitted on the open → errored or open → closed
 * transition, `"close"` only on a transition INTO `closed`, and `closed` has
 * no outgoing emissions.
 */
type AdapterTerminal =
    | { readonly kind: "open" }
    | { readonly kind: "errored" }
    | { readonly kind: "closed" };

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
     * The terminal-event machine (see the file-header contract). Every event
     * emission in the class is gated through {@link handleForwardedError},
     * {@link handleForwardedClose}, or {@link handlePumpFailure}, which are
     * the only mutators. WHY no separate pump-dead flag: a pump failure always
     * drives this machine into `"closed"`, so the machine already forbids a
     * pump restart after a failure.
     */
    private terminal: AdapterTerminal = { kind: "open" };

    public constructor(tls: TlsConnection) {
        this.id = createId("tls") as TransportId;
        this.tls = tls;
        // Forward close/error from the TLS connection onto the adapter's
        // PRIVATE emitter — never the shared injected bus — through the
        // terminal machine, which deduplicates against the pump's own failure
        // sequence (see file header).
        this.tls.on("close", () => {
            this.handleForwardedClose();
        });
        this.tls.on("error", (err: unknown) => {
            this.handleForwardedError(err);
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
        // A terminal sequence that already started (forwarded error/close, or
        // a pump failure — which always lands the machine in "closed") means
        // the pump must never restart: a broken record stream cannot be
        // re-pumped, and events after the terminal pair would violate the
        // contract.
        if (this.pumpRunning || this.terminal.kind !== "open") {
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
     * Forwarded TLS "error": deliver it only if it is the FIRST error of the
     * terminal sequence (machine in `"open"`); anything else is a duplicate or
     * post-close noise and is suppressed. The machine parks in `"errored"`
     * until a `"close"` completes the sequence — the pump keeps running
     * (a TLS alert does not reject read()), and the pump's own failure later
     * still contributes the mandatory `"close"`.
     */
    private handleForwardedError(err: unknown): void {
        switch (this.terminal.kind) {
            case "open":
                this.terminal = { kind: "errored" };
                this.internalEmitter.emit("error", err);
                this.rejectReadWaiters(err);
                break;
            case "errored":
            case "closed":
                // At most one "error" ever reaches listeners.
                return;
            default:
                return assertNever(this.terminal);
        }
    }

    /**
     * Forwarded TLS "close": it is the sequence's one "close" unless the
     * machine already delivered one — which happens after a pump failure
     * (the pump emits error + its own close, and real stacks commonly forward
     * a close right after; the TcpTransport shape) or after an earlier
     * forwarded close. Exactly one "close", always last.
     */
    private handleForwardedClose(): void {
        switch (this.terminal.kind) {
            case "open":
            case "errored":
                this.terminal = { kind: "closed" };
                // Wake pending read() callers before announcing the close —
                // TcpTransport's close handler rejects the pending read first
                // too, so no consumer is left hanging on a dead stream.
                this.rejectReadWaiters(new FetchError("TLS transport closed while a read was pending"));
                this.internalEmitter.emit("close", false);
                break;
            case "closed":
                // Never a second "close".
                return;
            default:
                return assertNever(this.terminal);
        }
    }

    /**
     * Terminal pump failure: stop the pump for good, wake pending read()
     * callers, and complete the terminal sequence — "error" first unless a
     * forwarded "error" already delivered the failure, then ALWAYS this
     * adapter's own "close" with hadError = true. That closing event is what
     * unblocks push consumers (HTTP/1.1 wakes its pending response read on
     * "close" — it never listens for "error") when the TLS connection dies
     * silently, i.e. when tls.read() rejects without the TLS connection
     * emitting anything. If a "close" was already delivered (local close()
     * forwarded first), the rejection emits nothing further — the sequence is
     * complete — but pending readers are still woken so nothing hangs.
     */
    private handlePumpFailure(cause: unknown): void {
        switch (this.terminal.kind) {
            case "open":
                this.terminal = { kind: "closed" };
                this.internalEmitter.emit("error", cause);
                this.rejectReadWaiters(cause);
                this.internalEmitter.emit("close", true);
                return;
            case "errored":
                this.terminal = { kind: "closed" };
                this.rejectReadWaiters(cause);
                this.internalEmitter.emit("close", true);
                return;
            case "closed":
                this.rejectReadWaiters(cause);
                return;
            default:
                return assertNever(this.terminal);
        }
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
