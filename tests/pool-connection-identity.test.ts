/**
 * Connection-identity tests for the pool's teardown + concurrent-establish
 * interleavings. Everything here is driven with controlled promises (gated
 * transport factories, deferred server responses) — no sleeps, no races.
 *
 * Pinned invariants:
 *   1. A failing request force-closes the connection IT borrowed, and never
 *      whatever connection currently occupies the pool key.
 *   2. A concurrent establish that loses the store race never overwrites or
 *      evicts the live entry — its connection travels as a one-shot (never
 *      pooled) and is retired exactly once, at its release/teardown, so no
 *      open socket is ever orphaned and no healthy entry is wrongly evicted.
 *   3. An establish completing after a teardown stores its live connection
 *      normally — the torn-down key never blocks a healthy redial.
 */
import { describe, expect, it } from "vitest";
import { EventEmitter } from "node:events";
import type { Transport, TransportId, TransportState } from "@browsercore/transport";
import type { BrowserProfile, ProfileId } from "@browsercore/profiles";
import { createClient } from "../src/client.js";
import { createPool, type ConnectionPool } from "../src/pool.js";
import { AbortError } from "../src/errors.js";
import { parseUrl } from "../src/url.js";
import type { Clock, ParsedUrl, TimerHandle } from "../src/types.js";
import { stubEvents } from "./helpers/test-platform.js";
import { H2FakeTransport } from "./h2-server.js";

// ---------------------------------------------------------------------------
// Gated dial + inspectable transport. `killSilently` models a server that
// closed the socket BEFORE the pool's close event was processed: the state
// flips to closed but no `close` event fires, so only the take-path liveness
// check can notice.
// ---------------------------------------------------------------------------

class IdentityTransport extends EventEmitter implements Transport {
    public readonly id: TransportId;
    private _state: TransportState = { state: "open" };
    public closeCount = 0;

    constructor(name: string) {
        super();
        this.id = name as TransportId;
    }

    public get state(): TransportState {
        return this._state;
    }

    public write(): Promise<void> {
        return Promise.resolve();
    }

    public read(): Promise<Uint8Array> {
        return new Promise(() => {});
    }

    public close(): Promise<void> {
        if (this._state.state !== "open") {
            return Promise.resolve();
        }
        this.closeCount += 1;
        this._state = { state: "closed", reason: { kind: "client_close" } };
        this.emit("close", false);
        return Promise.resolve();
    }

    /** Flip to closed WITHOUT emitting `close` and without counting a close(). */
    public killSilently(): void {
        this._state = { state: "closed", reason: { kind: "remote_close" } };
    }

    /**
     * Deliver the `close` event for an already-dead transport — the model for
     * a close event that arrives LATE, after the pool replaced the connection
     * (the state flipped first; the event was only processed now).
     */
    public emitLateClose(): void {
        this.emit("close", false);
    }
}

/** A scheduled virtual timer. The object itself is the opaque TimerHandle. */
interface VirtualTimer {
    readonly dueMs: number;
    readonly sequence: number;
    fire(): void;
}

/**
 * Manual-advance Clock: `advance()` moves monotonic time and synchronously
 * fires every timer whose deadline has passed, in due-then-FIFO order. The
 * pool's idle-eviction timers arm on it, so deadline assertions are exact
 * virtual instants with zero real timers.
 */
class ManualClock implements Clock {
    private monoMs = 0;
    private nextSequence = 0;
    private readonly pending = new Set<VirtualTimer>();
    /** Milliseconds of every `setTimeout` call, in order — arm-count assertions. */
    public readonly arms: number[] = [];

    public now(): number {
        return 1_700_000_000_000 + this.monoMs;
    }

    public monotonic(): number {
        return this.monoMs;
    }

    public sleep(ms: number): Promise<void> {
        return new Promise<void>((resolve) => {
            this.setTimeout(ms, resolve);
        });
    }

    public setTimeout(ms: number, fn: () => void): TimerHandle {
        const timer: VirtualTimer = {
            dueMs: this.monoMs + ms,
            sequence: this.nextSequence++,
            fire: fn,
        };
        this.pending.add(timer);
        this.arms.push(ms);
        return timer;
    }

    public clearTimeout(handle: TimerHandle): void {
        this.pending.delete(handle as VirtualTimer);
    }

    public advance(deltaMs: number): void {
        const targetMs = this.monoMs + deltaMs;
        for (;;) {
            let next: VirtualTimer | undefined;
            for (const timer of this.pending) {
                if (timer.dueMs > targetMs) {
                    continue;
                }
                if (
                    next === undefined ||
                    timer.dueMs < next.dueMs ||
                    (timer.dueMs === next.dueMs && timer.sequence < next.sequence)
                ) {
                    next = timer;
                }
            }
            if (next === undefined) {
                break;
            }
            this.pending.delete(next);
            this.monoMs = Math.max(this.monoMs, next.dueMs);
            next.fire();
        }
        this.monoMs = targetMs;
    }

    public get pendingCount(): number {
        return this.pending.size;
    }
}

interface Gate {
    readonly promise: Promise<void>;
    resolve(): void;
}

/** A manually resolved promise — the controlled-interleaving primitive. */
function gate(): Gate {
    let resolve!: () => void;
    const promise = new Promise<void>((r) => {
        resolve = r;
    });
    return { promise, resolve: () => resolve() };
}

/** Drain pending microtasks (connection handshakes, watcher callbacks). */
async function flush(): Promise<void> {
    for (let i = 0; i < 8; i++) {
        // eslint-disable-next-line no-await-in-loop
        await new Promise<void>((r) => {
            queueMicrotask(() => r());
        });
    }
}

function fallbackProfile(): BrowserProfile {
    return {
        id: "default" as ProfileId,
        name: "default",
        version: "0.0.0",
        tls: {
            cipherSuites: [],
            extensionOrder: [],
            supportedVersions: [],
            keyShareGroups: [],
            signatureAlgorithms: [],
            grease: false,
        },
        http2: {
            settings: {},
            initialWindowSize: 65535,
            maxFrameSize: 16384,
            headerTableSize: 4096,
            weight: 16,
        },
        http1: {
            defaultHeaders: {},
            headerOrder: [],
            connection: "keep-alive",
            acceptEncoding: "gzip",
        },
    };
}

const lookup = (_id: ProfileId): BrowserProfile | undefined => undefined;
const url = (s: string): ParsedUrl => parseUrl(s);

/** A pool whose Nth dial returns gated transport N (resolve the gate to let the establish finish). */
function makeGatedPool(opts?: { idleTimeoutMs?: number; clock?: Clock }): {
    pool: ConnectionPool;
    gates: Gate[];
    transports: IdentityTransport[];
} {
    const gates: Gate[] = [gate(), gate(), gate()];
    const transports: IdentityTransport[] = [];
    const pool = createPool(
        {
            events: stubEvents(),
            // Conditional spreads keep the keys ABSENT (not undefined) under
            // exactOptionalPropertyTypes when the option is not requested.
            ...(opts?.idleTimeoutMs === undefined ? {} : { idleTimeoutMs: opts.idleTimeoutMs }),
            ...(opts?.clock === undefined ? {} : { clock: opts.clock }),
            transportFactory: (host, port) => {
                void host;
                void port;
                const n = transports.length;
                const transport = new IdentityTransport(`t${n}`);
                transports.push(transport);
                const g = gates[n] ?? gate();
                return g.promise.then(() => transport);
            },
        },
        lookup,
        fallbackProfile(),
    );
    return { pool, gates, transports };
}

describe("pool — concurrent establishes for one key (identity bookkeeping)", () => {
    it("the establish loser never overwrites the live entry: it is a one-shot, retired at release", async () => {
        const { pool, gates, transports } = makeGatedPool();
        try {
            // Two concurrent takes for the same key: both dials in flight.
            const p1 = pool.getConnection(url("http://example.com/"), undefined);
            const p2 = pool.getConnection(url("http://example.com/"), undefined);

            // R1's handshake completes first: its connection is stored.
            gates[0]?.resolve();
            const c1 = await p1;

            // R2's handshake completes second: the key already holds a LIVE
            // entry, so c2 must be handed out WITHOUT being pooled.
            gates[1]?.resolve();
            const c2 = await p2;

            expect(c2).not.toBe(c1);
            expect(transports).toHaveLength(2);
            // Neither dial was killed: both connections are usable.
            expect(transports[0]?.state.state).toBe("open");
            expect(transports[1]?.state.state).toBe("open");

            // The POOLED entry is still c1 — a fresh take reuses it and dials
            // nothing new. c1 must be returned first: an HTTP/1.1 connection
            // is exclusive while a request holds it.
            pool.release(url("http://example.com/"), undefined, c1);
            const again = await pool.getConnection(url("http://example.com/"), undefined);
            expect(again).toBe(c1);
            expect(transports).toHaveLength(2);

            // Returning the loser retires it exactly once (it has no pool
            // entry to go back to), and leaves the pooled entry untouched.
            pool.release(url("http://example.com/"), undefined, c2);
            await flush();
            expect(transports[1]?.closeCount).toBe(1);
            expect(transports[0]?.closeCount).toBe(0);
            pool.release(url("http://example.com/"), undefined, again);
            const afterRelease = await pool.getConnection(url("http://example.com/"), undefined);
            expect(afterRelease).toBe(c1);
            expect(transports).toHaveLength(2);
        } finally {
            await pool.drain();
        }
    });

    it("a failing request tears down only the connection it borrowed, never the key's current occupant", async () => {
        const { pool, gates, transports } = makeGatedPool();
        try {
            // R1 borrows c1.
            gates[0]?.resolve();
            const c1 = await pool.getConnection(url("http://example.com/"), undefined);

            // The server silently closes c1's socket (close event NOT yet
            // delivered), and R2's take discards the dead entry + dials fresh.
            transports[0]?.killSilently();
            gates[1]?.resolve();
            const c2 = await pool.getConnection(url("http://example.com/"), undefined);
            expect(c2).not.toBe(c1);
            expect(transports).toHaveLength(2);

            // R1 now fails: its teardown names ITS OWN dead socket and must
            // leave c2 — the key's current occupant — completely alone.
            pool.teardown(url("http://example.com/"), undefined, c1);
            expect(transports[0]?.state.state).toBe("closed");
            expect(transports[1]?.closeCount).toBe(0);
            expect(transports[1]?.state.state).toBe("open");

            // c2 survives as the pooled entry: no re-dial, same connection
            // once its borrow is returned (HTTP/1.1 exclusivity).
            pool.release(url("http://example.com/"), undefined, c2);
            const again = await pool.getConnection(url("http://example.com/"), undefined);
            expect(again).toBe(c2);
            expect(transports).toHaveLength(2);
        } finally {
            await pool.drain();
        }
    });

    it("teardown of a lost-race one-shot retires that one-shot and never evicts the pooled entry", async () => {
        const { pool, gates, transports } = makeGatedPool();
        try {
            const p1 = pool.getConnection(url("http://example.com/"), undefined);
            const p2 = pool.getConnection(url("http://example.com/"), undefined);
            gates[0]?.resolve();
            const c1 = await p1;
            gates[1]?.resolve();
            const c2 = await p2; // one-shot loser
            expect(c2).not.toBe(c1);

            // The one-shot's request fails: teardown closes c2's socket and
            // must NOT evict the entry — the key still maps c1.
            pool.teardown(url("http://example.com/"), undefined, c2);
            expect(transports[1]?.closeCount).toBe(1);
            expect(transports[0]?.closeCount).toBe(0);
            // c1 is returned before the fresh take (HTTP/1.1 exclusivity).
            pool.release(url("http://example.com/"), undefined, c1);
            const again = await pool.getConnection(url("http://example.com/"), undefined);
            expect(again).toBe(c1);
            expect(transports).toHaveLength(2);
        } finally {
            await pool.drain();
        }
    });

    it("an establish completing after a teardown stores its live connection (no resurrection, no orphan)", async () => {
        const { pool, gates, transports } = makeGatedPool();
        try {
            gates[0]?.resolve();
            const c1 = await pool.getConnection(url("http://example.com/"), undefined);

            // R2's dial starts while c1 is pooled — kill c1 silently so R2's
            // take discards the dead entry and dials (gated, in flight).
            transports[0]?.killSilently();
            const p2 = pool.getConnection(url("http://example.com/"), undefined);

            // R1 fails while R2's establish is still in flight: its teardown
            // names the dead c1 socket and cannot touch the dial in flight.
            pool.teardown(url("http://example.com/"), undefined, c1);
            expect(transports[0]?.state.state).toBe("closed");
            expect(transports[1]?.state.state).toBe("open");

            // R2's establish now completes into an EMPTY key: it is stored
            // normally and handed out live on the next take.
            gates[1]?.resolve();
            const c2 = await p2;
            expect(transports).toHaveLength(2);
            expect(transports[1]?.state.state).toBe("open");
            // c2 is returned before the fresh take (HTTP/1.1 exclusivity).
            pool.release(url("http://example.com/"), undefined, c2);
            const again = await pool.getConnection(url("http://example.com/"), undefined);
            expect(again).toBe(c2);
            expect(transports).toHaveLength(2);
        } finally {
            await pool.drain();
        }
    });
});

describe("pool — idle deadlines survive stale triggers (manual clock)", () => {
    it("a replaced connection's late close event must not cancel the incumbent's idle deadline", async () => {
        const clock = new ManualClock();
        const { pool, gates, transports } = makeGatedPool({ idleTimeoutMs: 300, clock });
        try {
            gates[0]?.resolve();
            await pool.getConnection(url("http://example.com/"), undefined);
            expect(clock.arms).toEqual([300]);

            // C1 dies silently; the next take discards it and stores C2
            // (deadline re-armed), and C2's release re-arms it again. One
            // live timer remains — C2's.
            transports[0]?.killSilently();
            gates[1]?.resolve();
            const c2 = await pool.getConnection(url("http://example.com/"), undefined);
            pool.release(url("http://example.com/"), undefined, c2);
            expect(clock.arms).toEqual([300, 300, 300]);
            expect(clock.pendingCount).toBe(1);

            // The REPLACED connection's close event finally arrives: a stale
            // trigger (identity mismatch) that must leave C2's deadline —
            // and every other timer — exactly as it was.
            transports[0]?.emitLateClose();
            await flush();
            expect(clock.pendingCount).toBe(1);
            expect(clock.arms).toEqual([300, 300, 300]);

            // C2 is evicted exactly at its OWN deadline: alive one virtual
            // ms short, evicted on the dot.
            clock.advance(299);
            await flush();
            expect(transports[1]?.state.state).toBe("open");
            clock.advance(1);
            await flush();
            expect(transports[1]?.state.state).toBe("closed");
        } finally {
            await pool.drain();
        }
    });
});

describe("pool — interleaving pinning (identity bookkeeping)", () => {
    it("three concurrent takes on an empty key: first completer stores, later completers are one-shots retired exactly once", async () => {
        const { pool, gates, transports } = makeGatedPool();
        try {
            const p1 = pool.getConnection(url("http://example.com/"), undefined);
            const p2 = pool.getConnection(url("http://example.com/"), undefined);
            const p3 = pool.getConnection(url("http://example.com/"), undefined);
            gates[0]?.resolve();
            const c1 = await p1;
            gates[1]?.resolve();
            const c2 = await p2;
            gates[2]?.resolve();
            const c3 = await p3;
            expect(transports).toHaveLength(3);
            expect(c2).not.toBe(c1);
            expect(c3).not.toBe(c1);
            expect(c3).not.toBe(c2);

            // Ownership sits with the first completer: a fresh take reuses c1
            // once its borrow is returned (HTTP/1.1 exclusivity).
            pool.release(url("http://example.com/"), undefined, c1);
            const again = await pool.getConnection(url("http://example.com/"), undefined);
            expect(again).toBe(c1);

            // Each one-shot retires exactly once, at its own release; the
            // pooled entry is untouched by the retirements.
            pool.release(url("http://example.com/"), undefined, c2);
            pool.release(url("http://example.com/"), undefined, c3);
            await flush();
            expect(transports[0]?.closeCount).toBe(0);
            expect(transports[1]?.closeCount).toBe(1);
            expect(transports[2]?.closeCount).toBe(1);
            pool.release(url("http://example.com/"), undefined, again);
            expect(await pool.getConnection(url("http://example.com/"), undefined)).toBe(c1);
            expect(transports).toHaveLength(3);
        } finally {
            await pool.drain();
        }
    });

    it("ownership is completion order, not call order: the loser-completing-first stores", async () => {
        const { pool, gates, transports } = makeGatedPool();
        try {
            const p1 = pool.getConnection(url("http://example.com/"), undefined);
            const p2 = pool.getConnection(url("http://example.com/"), undefined);
            // The SECOND dial completes first: its connection stores, and the
            // FIRST caller's connection becomes the one-shot.
            gates[1]?.resolve();
            const c2 = await p2;
            gates[0]?.resolve();
            const c1 = await p1;
            expect(c1).not.toBe(c2);
            // c2 is returned before the fresh take (HTTP/1.1 exclusivity).
            pool.release(url("http://example.com/"), undefined, c2);
            expect(await pool.getConnection(url("http://example.com/"), undefined)).toBe(c2);
            pool.release(url("http://example.com/"), undefined, c1);
            await flush();
            expect(transports[0]?.closeCount).toBe(1);
            expect(transports[1]?.closeCount).toBe(0);
        } finally {
            await pool.drain();
        }
    });

    it("a late completer over a DEAD incumbent is pooled; the stale handed-out connections retire at release", async () => {
        const { pool, gates, transports } = makeGatedPool();
        try {
            gates[0]?.resolve();
            const c1 = await pool.getConnection(url("http://example.com/"), undefined);
            transports[0]?.killSilently();
            // Two racers dial: the take discarded the dead entry before both.
            const p2 = pool.getConnection(url("http://example.com/"), undefined);
            const p3 = pool.getConnection(url("http://example.com/"), undefined);
            gates[1]?.resolve();
            const c2 = await p2; // stores into the empty key
            // C2 dies BEFORE the third completer finishes: at store time the
            // key holds a DEAD incumbent, which the store discards.
            transports[1]?.killSilently();
            gates[2]?.resolve();
            const c3 = await p3;
            expect(c3).not.toBe(c2);
            // c3 is returned before the fresh take (HTTP/1.1 exclusivity).
            pool.release(url("http://example.com/"), undefined, c3);
            expect(await pool.getConnection(url("http://example.com/"), undefined)).toBe(c3);
            expect(transports).toHaveLength(3);
            // The stale handed-out connections retire at their releases
            // (both were already dead — the retirement adds no second close)
            // and never touch the live incumbent.
            pool.release(url("http://example.com/"), undefined, c1);
            pool.release(url("http://example.com/"), undefined, c2);
            await flush();
            expect(transports[0]?.state.state).toBe("closed");
            expect(transports[1]?.state.state).toBe("closed");
            expect(transports[2]?.closeCount).toBe(0);
            expect(transports[2]?.state.state).toBe("open");
        } finally {
            await pool.drain();
        }
    });

    it("a server close racing a release: no resurrection, no re-armed timer", async () => {
        const clock = new ManualClock();
        const { pool, gates, transports } = makeGatedPool({ idleTimeoutMs: 300, clock });
        gates[0]?.resolve();
        const c1 = await pool.getConnection(url("http://example.com/"), undefined);
        pool.release(url("http://example.com/"), undefined, c1);
        expect(clock.pendingCount).toBe(1);

        // The server's close event arrives first: the entry is evicted and
        // its deadline cleared.
        transports[0]?.close();
        await flush();
        expect(clock.pendingCount).toBe(0);
        expect(transports[0]?.closeCount).toBe(1);

        // The racing release lands after the eviction: identity mismatch —
        // the retired connection is closed (harmlessly), the entry stays
        // gone, and no idle timer re-appears.
        expect(() => pool.release(url("http://example.com/"), undefined, c1)).not.toThrow();
        await flush();
        expect(clock.pendingCount).toBe(0);
        expect(transports[0]?.closeCount).toBe(1);
        clock.advance(1_000);
        await flush();
        expect(transports).toHaveLength(1);

        // The key is genuinely empty: the next take dials fresh.
        gates[1]?.resolve();
        const c2 = await pool.getConnection(url("http://example.com/"), undefined);
        expect(transports).toHaveLength(2);
        expect(c2).not.toBe(c1);
        expect(clock.pendingCount).toBe(1);
    });

    it("release of a replaced-while-borrowed connection does not restart the incumbent's deadline", async () => {
        const clock = new ManualClock();
        const { pool, gates, transports } = makeGatedPool({ idleTimeoutMs: 300, clock });
        try {
            gates[0]?.resolve();
            const c1 = await pool.getConnection(url("http://example.com/"), undefined);
            transports[0]?.killSilently();
            gates[1]?.resolve();
            await pool.getConnection(url("http://example.com/"), undefined);
            expect(clock.arms).toEqual([300, 300]);
            expect(clock.pendingCount).toBe(1);

            // The stale borrower returns its REPLACED connection: C2's
            // deadline must not be re-armed (releasing a connection that is
            // no longer the entry has nothing to do with the incumbent).
            pool.release(url("http://example.com/"), undefined, c1);
            expect(clock.arms).toEqual([300, 300]);
            expect(clock.pendingCount).toBe(1);

            // C2 is evicted exactly at its original deadline.
            clock.advance(299);
            await flush();
            expect(transports[1]?.state.state).toBe("open");
            clock.advance(1);
            await flush();
            expect(transports[1]?.state.state).toBe("closed");
        } finally {
            await pool.drain();
        }
    });

    it("drain closes pooled entries and leaves an in-flight one-shot to its own release", async () => {
        const { pool, gates, transports } = makeGatedPool();
        // Both takes race on the empty key (gated): c1 stores, c2 is a one-shot.
        const p1 = pool.getConnection(url("http://example.com/"), undefined);
        const p2 = pool.getConnection(url("http://example.com/"), undefined);
        gates[0]?.resolve();
        const c1 = await p1;
        gates[1]?.resolve();
        const c2 = await p2;
        expect(c2).not.toBe(c1);

        await pool.drain();
        // The POOLED entry was drained; the one-shot was not drain's to close.
        expect(transports[0]?.closeCount).toBe(1);
        expect(transports[1]?.closeCount).toBe(0);
        expect(transports[1]?.state.state).toBe("open");

        // The one-shot's borrower still returns it: retired exactly once.
        pool.release(url("http://example.com/"), undefined, c2);
        await flush();
        expect(transports[1]?.closeCount).toBe(1);
    });

    it("teardown then release (double retirement) closes the raw dial exactly once and does not throw", async () => {
        const { pool, gates, transports } = makeGatedPool();
        gates[0]?.resolve();
        const c1 = await pool.getConnection(url("http://example.com/"), undefined);

        expect(() => pool.teardown(url("http://example.com/"), undefined, c1)).not.toThrow();
        expect(transports[0]?.closeCount).toBe(1);
        expect(() => pool.release(url("http://example.com/"), undefined, c1)).not.toThrow();
        await flush();
        // The raw dial saw exactly one close (the force close); the late
        // release added no second one.
        expect(transports[0]?.closeCount).toBe(1);

        // The pool survived the double retirement: a fresh take dials.
        gates[1]?.resolve();
        const c2 = await pool.getConnection(url("http://example.com/"), undefined);
        expect(transports).toHaveLength(2);
        expect(c2).not.toBe(c1);
    });
});

// ---------------------------------------------------------------------------
// Client level: the full dispatch loop through fetch — a failing (aborted)
// request and a concurrent completing request racing on the same origin.
// ---------------------------------------------------------------------------

const HEADER_END = new Uint8Array([0x0d, 0x0a, 0x0d, 0x0a]); // \r\n\r\n

function endsWithHeaderEnd(buffer: Uint8Array): boolean {
    if (buffer.length < 4) return false;
    for (let i = 0; i < 4; i++) {
        if (buffer[buffer.length - 4 + i] !== HEADER_END[i]) return false;
    }
    return true;
}

/**
 * A scripted HTTP/1.1 server side of a paired transport. The response is
 * written only when the test calls `respond()` — the controlled-promise
 * equivalent of a server that answers in its own time.
 */
function scriptServer(transport: H2FakeTransport): { respond(): void; requestSeen: Promise<void> } {
    let buffer = new Uint8Array(0);
    let requestResolve!: () => void;
    const requestSeen = new Promise<void>((r) => {
        requestResolve = r;
    });
    transport.on("data", (chunk: Uint8Array) => {
        const merged = new Uint8Array(buffer.length + chunk.length);
        merged.set(buffer);
        merged.set(chunk, buffer.length);
        buffer = merged;
        if (endsWithHeaderEnd(buffer)) {
            requestResolve();
        }
    });
    return {
        requestSeen,
        respond(): void {
            const body = new TextEncoder().encode("ok");
            const head = new TextEncoder().encode("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n");
            const out = new Uint8Array(head.length + body.length);
            out.set(head);
            out.set(body, head.length);
            void transport.write(out);
        },
    };
}

describe("client — failing request tears down its own connection only", () => {
    it("an aborted request force-closes its connection; the concurrent request's connection is untouched", async () => {
        const gates = [gate(), gate()];
        const clientTransports: H2FakeTransport[] = [];
        const servers: Array<ReturnType<typeof scriptServer>> = [];
        let dials = 0;
        const client = createClient({
            events: stubEvents(),
            tls: { certificateVerification: "none" },
            transportFactory: () => {
                const n = dials++;
                const pair = H2FakeTransport.pair();
                clientTransports.push(pair.client);
                servers.push(scriptServer(pair.server));
                return gates[n]?.promise.then(() => pair.client) ?? Promise.resolve(pair.client);
            },
        });
        try {
            // R1 and R2 race for the same origin; both dials are gated.
            const abort1 = new AbortController();
            const r1 = client.fetch("http://example.com/slow", { signal: abort1.signal });
            const r2 = client.fetch("http://example.com/fast");
            expect(dials).toBe(2);

            // R1's establish completes first and stores; R2's completes into
            // the occupied key and travels as a one-shot.
            gates[0]?.resolve();
            await flush();
            gates[1]?.resolve();
            await flush();

            // Both requests reached their servers.
            await servers[0]?.requestSeen;
            await servers[1]?.requestSeen;

            // R1 fails (abort) while R2 is still awaiting its scripted
            // response: the teardown must close R1's socket only.
            abort1.abort();
            await expect(r1).rejects.toThrow(AbortError);
            expect(clientTransports[0]?.state.state).toBe("closed");
            expect(clientTransports[1]?.state.state).toBe("open");

            // R2 completes on ITS connection and is released afterwards.
            servers[1]?.respond();
            expect(await r2).toMatchObject({ status: 200 });
            await flush();
            // Released one-shot is retired — no open socket left behind.
            expect(clientTransports[1]?.state.state).toBe("closed");

            // Exactly two dials ever happened: the teardown did not trigger a
            // redial, and the retired one-shot was never replaced.
            expect(dials).toBe(2);
        } finally {
            await client.close();
        }
    });
});
