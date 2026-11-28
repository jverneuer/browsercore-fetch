import { describe, expect, it } from "vitest";
import { EventEmitter } from "node:events";
import type {
    AlertLevel,
    CipherSuite,
    CloseReason,
    ProtocolVersion,
    ResumptionTicket,
    TlsConnection,
    TlsSessionId,
    TlsState,
} from "@browsercore/tls";
import { TlsError } from "@browsercore/tls";
import { adaptTlsToTransport, TlsTransportAdapter } from "../src/tls-adapter.js";
import { bounded, tick } from "./helpers/bounded.js";
import { ScriptedTls } from "./helpers/scripted-tls.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const bytes = (s: string): Uint8Array => encoder.encode(s);
const text = (chunk: unknown): string => decoder.decode(chunk as Uint8Array);

/**
 * A controllable fake {@link TlsConnection}. Tests set `.state`, queue reads,
 * record writes, and can emit close/error events to exercise the adapter's
 * event forwarding.
 */
class FakeTls extends EventEmitter implements TlsConnection {
    public readonly id: TlsSessionId = "tls-fake" as TlsSessionId;
    public readonly protocolVersion: ProtocolVersion = { name: "TLS 1.3", wire: 0x0304 };
    public readonly cipherSuite: CipherSuite = "TLS_AES_128_GCM_SHA256";
    // Declared optional (never explicitly-undefined) so the fake satisfies
    // `alpnProtocol?: string` under exactOptionalPropertyTypes.
    public alpnProtocol?: string = "h2";
    public state: TlsState = {
        state: "open",
        sessionId: this.id,
        protocolVersion: this.protocolVersion,
        cipherSuite: this.cipherSuite,
        alpnProtocol: "h2",
    };
    public readonly writes: Uint8Array[] = [];
    public readonly closes: Array<CloseReason | undefined> = [];
    /** Alerts handed to sendAlert, in call order (level + description pairs). */
    public readonly alerts: Array<{ level: AlertLevel; description: number }> = [];
    /** Server names queried via getResumptionTicket, in call order. */
    public readonly resumptionLookups: string[] = [];
    private readonly reads: Array<{ payload: Uint8Array }> = [];

    public write(data: Uint8Array): Promise<void> {
        this.writes.push(data);
        return Promise.resolve();
    }
    public async read(): Promise<{ payload: Uint8Array }> {
        const next = this.reads.shift();
        if (next === undefined) {
            // Block forever until the test unblocks; not needed for these tests.
            return new Promise(() => {});
        }
        return next;
    }
    public close(reason?: CloseReason): Promise<void> {
        this.closes.push(reason);
        return Promise.resolve();
    }
    public sendAlert(level: AlertLevel, description: number): Promise<void> {
        this.alerts.push({ level, description });
        return Promise.resolve();
    }
    public getResumptionTicket(serverName: string): ResumptionTicket | undefined {
        this.resumptionLookups.push(serverName);
        // The fake never stores tickets — no PSK resumption to offer.
        return undefined;
    }

    /** Push a fake decrypted record for the adapter to read. */
    public pushRead(payload: Uint8Array): void {
        this.reads.push({ payload });
    }
    public setState(s: TlsState): void {
        this.state = s;
    }
}

describe("TlsTransportAdapter — id", () => {
    it("generates its own tls_-prefixed TransportId independent of the TLS session", () => {
        const tls = new FakeTls();
        const adapter = new TlsTransportAdapter(tls);
        expect(adapter.id.startsWith("tls_")).toBe(true);
        // Independent of the underlying TLS session id.
        expect(adapter.id).not.toBe(tls.id);
    });
});

describe("TlsTransportAdapter — state projection", () => {
    it("projects connecting -> connecting", () => {
        const tls = new FakeTls();
        tls.setState({ state: "connecting" });
        expect(new TlsTransportAdapter(tls).state).toEqual({ state: "connecting" });
    });

    it("projects handshaking -> connecting", () => {
        const tls = new FakeTls();
        tls.setState({ state: "handshaking" });
        expect(new TlsTransportAdapter(tls).state).toEqual({ state: "connecting" });
    });

    it("projects open -> open", () => {
        const tls = new FakeTls();
        expect(new TlsTransportAdapter(tls).state.state).toBe("open");
    });

    it("projects closed + close_notify -> client_close", () => {
        const tls = new FakeTls();
        tls.setState({ state: "closed", reason: { kind: "close_notify" } });
        const st = new TlsTransportAdapter(tls).state;
        expect(st).toEqual({ state: "closed", reason: { kind: "client_close" } });
    });

    it("projects closed + transport_closed -> remote_close", () => {
        const tls = new FakeTls();
        tls.setState({ state: "closed", reason: { kind: "transport_closed" } });
        const st = new TlsTransportAdapter(tls).state;
        expect(st.state).toBe("closed");
        if (st.state === "closed") expect(st.reason.kind).toBe("remote_close");
    });

    it("projects closed + timeout -> timeout with afterMs", () => {
        const tls = new FakeTls();
        tls.setState({ state: "closed", reason: { kind: "timeout", afterMs: 7500 } });
        const st = new TlsTransportAdapter(tls).state;
        if (st.state === "closed") {
            expect(st.reason).toEqual({ kind: "timeout", afterMs: 7500 });
        }
    });

    it("projects closed + error -> error with the underlying error", () => {
        const tls = new FakeTls();
        const err = new TlsError("bad");
        tls.setState({ state: "closed", reason: { kind: "error", error: err } });
        const st = new TlsTransportAdapter(tls).state;
        if (st.state === "closed") {
            expect(st.reason.kind).toBe("error");
            if (st.reason.kind === "error") expect(st.reason.error).toBe(err);
        }
    });
});

describe("TlsTransportAdapter — IO forwarding", () => {
    it("write() forwards bytes to the underlying TLS connection", async () => {
        const tls = new FakeTls();
        const adapter = new TlsTransportAdapter(tls);
        const data = new TextEncoder().encode("hello");
        await adapter.write(data);
        expect(tls.writes).toEqual([data]);
    });

    it("read() returns only the payload of the decrypted record", async () => {
        const tls = new FakeTls();
        const payload = new TextEncoder().encode("decrypted");
        tls.pushRead(payload);
        const adapter = new TlsTransportAdapter(tls);
        const out = await adapter.read();
        expect(out).toEqual(payload);
    });

    it("close() forwards to tls.close() and ignores the reason arg", async () => {
        const tls = new FakeTls();
        const adapter = new TlsTransportAdapter(tls);
        // Pass a reason — the adapter must not forward it (TLS close_notify is
        // its own concern); the call simply resolves.
        await adapter.close({ kind: "client_close" });
        expect(tls.closes).toHaveLength(1);
        expect(tls.closes[0]).toBeUndefined();
    });
});

describe("TlsTransportAdapter — event forwarding", () => {
    it("forwards the TLS 'close' event as an adapter 'close' event with false", async () => {
        const tls = new FakeTls();
        const adapter = new TlsTransportAdapter(tls);
        let fired = false;
        adapter.on("close", (val) => {
            fired = true;
            expect(val).toBe(false);
        });
        tls.emit("close");
        expect(fired).toBe(true);
    });

    it("forwards the TLS 'error' event as an adapter 'error' event", () => {
        const tls = new FakeTls();
        const adapter = new TlsTransportAdapter(tls);
        let seen: unknown;
        adapter.on("error", (err) => {
            seen = err;
        });
        const err = new Error("boom");
        tls.emit("error", err);
        expect(seen).toBe(err);
    });
});

// ---------------------------------------------------------------------------
// EventProvider surface — the adapter satisfies Transport's event surface via
// a PRIVATE EventEmitter (not the shared injected bus). These tests exercise
// every delegation method against that private emitter to lock in behavior and
// keep coverage on the thin delegation layer.
// ---------------------------------------------------------------------------
describe("TlsTransportAdapter — EventProvider surface (private emitter)", () => {
    it("emit() delivers to on() listeners on the private bus", () => {
        const adapter = new TlsTransportAdapter(new FakeTls());
        let seen: unknown;
        adapter.on("data", (val) => { seen = val; });
        adapter.emit("data", 42);
        expect(seen).toBe(42);
    });

    it("once() fires a listener exactly once on the private bus", () => {
        const adapter = new TlsTransportAdapter(new FakeTls());
        let count = 0;
        adapter.once("tick", () => { count++; });
        adapter.emit("tick");
        adapter.emit("tick");
        expect(count).toBe(1);
    });

    it("off() removes a listener registered via on()", () => {
        const adapter = new TlsTransportAdapter(new FakeTls());
        let count = 0;
        const cb = (): void => { count++; };
        adapter.on("x", cb);
        adapter.emit("x");
        adapter.off("x", cb);
        adapter.emit("x");
        expect(count).toBe(1);
    });

    it("removeListener() is an alias that removes a listener", () => {
        const adapter = new TlsTransportAdapter(new FakeTls());
        let count = 0;
        const cb = (): void => { count++; };
        adapter.on("y", cb);
        adapter.removeListener("y", cb);
        adapter.emit("y");
        expect(count).toBe(0);
    });

    it("listenerCount() reflects registered listeners", () => {
        const adapter = new TlsTransportAdapter(new FakeTls());
        expect(adapter.listenerCount("z")).toBe(0);
        const cb = (): void => {};
        adapter.on("z", cb);
        expect(adapter.listenerCount("z")).toBe(1);
    });

    it("removeAllListeners() clears listeners for an event", () => {
        const adapter = new TlsTransportAdapter(new FakeTls());
        let count = 0;
        adapter.on("w", () => { count++; });
        adapter.on("w", () => { count++; });
        adapter.removeAllListeners("w");
        adapter.emit("w");
        expect(count).toBe(0);
    });

    it("removeAllListeners() with no arg clears all events", () => {
        const adapter = new TlsTransportAdapter(new FakeTls());
        adapter.on("a", () => {});
        adapter.on("b", () => {});
        adapter.removeAllListeners();
        expect(adapter.listenerCount("a")).toBe(0);
        expect(adapter.listenerCount("b")).toBe(0);
    });
});

describe("adaptTlsToTransport", () => {
    it("returns a TlsTransportAdapter wrapping the connection", () => {
        const tls = new FakeTls();
        const transport = adaptTlsToTransport(tls);
        expect(transport).toBeInstanceOf(TlsTransportAdapter);
        expect(transport.state.state).toBe("open");
    });
});

// ---------------------------------------------------------------------------
// Exhaustiveness-check tests for the two `assertNever` default branches in
// tlsToTransportState (line 82) and tlsCloseReasonToTransport (line 98).
// These branches are unreachable in normal operation — they fire only if a
// new TlsState or TlsCloseReasonType variant is added without a matching
// case. We force them by feeding a forged state/reason through the same
// code path the adapter uses, so the default branch is covered.
// ---------------------------------------------------------------------------

describe("tlsToTransportState — exhaustiveness default branch", () => {
    it("throws via assertNever for an unhandled TlsState variant", () => {
        // The adapter reads `this.tls.state` through tlsToTransportState.
        // We set a forged state whose `state` discriminant is not one of
        // connecting/handshaking/open/closed, forcing the default branch.
        const tls = new FakeTls();
        tls.setState({ state: "surprise" } as never);
        const adapter = new TlsTransportAdapter(tls);
        expect(() => adapter.state).toThrowError(/Unexpected value/);
    });
});

describe("tlsCloseReasonToTransport — exhaustiveness default branch", () => {
    it("throws via assertNever for an unhandled TlsCloseReasonType variant", () => {
        // A closed state with a forged reason.kind forces the default branch
        // of tlsCloseReasonToTransport.
        const tls = new FakeTls();
        tls.setState({ state: "closed", reason: { kind: "surprise" } } as never);
        const adapter = new TlsTransportAdapter(tls);
        expect(() => adapter.state).toThrowError(/Unexpected value/);
    });
});

// ---------------------------------------------------------------------------
// Dual-delivery pump (the HTTP/1.1-over-TLS fix). http1 is push-driven
// (transport.on("data") only) and http2 is pull-driven (transport.read()
// only); these tests drive both consumption paths against a scripted fake
// whose read() the test settles call by call, asserting order, exactly-once
// delivery, and pump lifecycle.
// ---------------------------------------------------------------------------

describe("TlsTransportAdapter — pull mode (no data listener ever attached)", () => {
    it("read() passes through and tls.read() is called only by the adapter's read()", async () => {
        const tls = new ScriptedTls();
        const adapter = new TlsTransportAdapter(tls);
        const pending = bounded(adapter.read(), "pull-mode read");
        // The passthrough itself is the only tls.read() — no eager pump read.
        expect(tls.readCallCount).toBe(1);
        tls.resolveRead(bytes("P1"));
        expect(await pending).toEqual(bytes("P1"));
        // No pump ever started, so no further reads were issued on its own.
        expect(tls.readCallCount).toBe(1);
        expect(tls.pendingReadCount).toBe(0);
    });
});

describe("TlsTransportAdapter — push mode pump", () => {
    it("attaching on('data') starts exactly one pump; payloads are emitted in order exactly once; a second listener starts no second pump", async () => {
        const tls = new ScriptedTls();
        const adapter = new TlsTransportAdapter(tls);
        const first: string[] = [];
        const second: string[] = [];
        adapter.on("data", (chunk) => {
            first.push(text(chunk));
        });
        // First pump read is issued synchronously with the attach.
        expect(tls.readCallCount).toBe(1);
        adapter.on("data", (chunk) => {
            second.push(text(chunk));
        });
        expect(tls.readCallCount).toBe(1); // no second pump's read

        tls.resolveRead(bytes("one"));
        await tick();
        expect(tls.readCallCount).toBe(2); // exactly one follow-up read for one payload
        tls.resolveRead(bytes("two"));
        await tick();

        expect(first).toEqual(["one", "two"]);
        expect(second).toEqual(["one", "two"]);
    });

    it("once('data') fires exactly once; the pump keeps running while on() listeners remain", async () => {
        const tls = new ScriptedTls();
        const adapter = new TlsTransportAdapter(tls);
        const onceSeen: string[] = [];
        let onCount = 0;
        adapter.once("data", (chunk) => {
            onceSeen.push(text(chunk));
        });
        adapter.on("data", () => {
            onCount++;
        });

        tls.resolveRead(bytes("first"));
        await tick();
        expect(onceSeen).toEqual(["first"]);
        expect(onCount).toBe(1);
        expect(tls.readCallCount).toBe(2); // pump did not stop when once() self-removed

        tls.resolveRead(bytes("second"));
        await tick();
        expect(onceSeen).toEqual(["first"]); // once() did not fire again
        expect(onCount).toBe(2);
    });

    it("read() in push mode returns the same bytes in order with no duplication or loss relative to the 'data' listener", async () => {
        const tls = new ScriptedTls();
        const adapter = new TlsTransportAdapter(tls);
        const listenerChunks: string[] = [];
        adapter.on("data", (chunk) => {
            listenerChunks.push(text(chunk));
        });

        // Reader waiting BEFORE delivery: waiter path.
        const readA = bounded(adapter.read(), "read a");
        tls.resolveRead(bytes("a"));
        await tick();
        expect(listenerChunks).toEqual(["a"]);
        expect(await readA).toEqual(bytes("a"));

        // Reader arriving AFTER delivery: queued-reader-copy path.
        tls.resolveRead(bytes("b"));
        await tick();
        expect(listenerChunks).toEqual(["a", "b"]);
        expect(await bounded(adapter.read(), "read b")).toEqual(bytes("b"));

        tls.resolveRead(bytes("c"));
        await tick();
        expect(await bounded(adapter.read(), "read c")).toEqual(bytes("c"));
        expect(listenerChunks).toEqual(["a", "b", "c"]);
    });

    it("removing the last 'data' listener stops the pump; the in-flight payload is retained and returned by a later read()", async () => {
        const tls = new ScriptedTls();
        const adapter = new TlsTransportAdapter(tls);
        const seen: string[] = [];
        const listener = (chunk: unknown): void => {
            seen.push(text(chunk));
        };
        adapter.on("data", listener);

        tls.resolveRead(bytes("delivered"));
        await tick();
        expect(seen).toEqual(["delivered"]);

        adapter.off("data", listener);
        expect(tls.readCallCount).toBe(2); // in-flight read outstanding
        tls.resolveRead(bytes("in-flight"));
        await tick();
        await tick();
        // Pump stopped without broadcasting: nothing reached the (removed)
        // listener and no further reads were issued.
        expect(seen).toEqual(["delivered"]);
        expect(tls.readCallCount).toBe(2);
        expect(adapter.listenerCount("data")).toBe(0);

        // The queue keeps the stream intact for read() callers: first the
        // queued reader copy of the already-broadcast chunk, then the retained
        // in-flight payload — oldest bytes first, nothing lost.
        expect(await bounded(adapter.read(), "queued reader copy")).toEqual(bytes("delivered"));
        expect(await bounded(adapter.read(), "retained read")).toEqual(bytes("in-flight"));
    });

    it("re-attaching a listener delivers retained bytes first, then newly read payloads, in order", async () => {
        const tls = new ScriptedTls();
        const adapter = new TlsTransportAdapter(tls);
        const firstListener: string[] = [];
        const secondListener: string[] = [];
        const first = (chunk: unknown): void => {
            firstListener.push(text(chunk));
        };
        const second = (chunk: unknown): void => {
            secondListener.push(text(chunk));
        };
        adapter.on("data", first);
        tls.resolveRead(bytes("r1"));
        await tick();

        adapter.off("data", first);
        tls.resolveRead(bytes("r2")); // in-flight when the listener left → retained
        await tick();
        expect(firstListener).toEqual(["r1"]); // r2 was never broadcast

        adapter.on("data", second);
        tls.resolveRead(bytes("r3"));
        await tick();

        // Retained first, then new — and the old listener saw none of it.
        expect(secondListener).toEqual(["r2", "r3"]);
        expect(firstListener).toEqual(["r1"]);
    });

    it("removeAllListeners() behaves like removing the last listener: pump stops, in-flight payload retained", async () => {
        const tls = new ScriptedTls();
        const adapter = new TlsTransportAdapter(tls);
        const seen: string[] = [];
        adapter.on("data", (chunk) => {
            seen.push(text(chunk));
        });
        tls.resolveRead(bytes("x"));
        await tick();
        expect(seen).toEqual(["x"]);

        adapter.removeAllListeners();
        tls.resolveRead(bytes("y"));
        await tick();
        await tick();
        expect(seen).toEqual(["x"]); // "y" retained, not broadcast
        // Stream order kept for readers: the queued copy of "x", then "y".
        expect(await bounded(adapter.read(), "queued reader copy")).toEqual(bytes("x"));
        expect(await bounded(adapter.read(), "retained read")).toEqual(bytes("y"));
    });

    it("removeAllListeners('data') behaves the same for the pump", async () => {
        const tls = new ScriptedTls();
        const adapter = new TlsTransportAdapter(tls);
        const seen: string[] = [];
        adapter.on("data", (chunk) => {
            seen.push(text(chunk));
        });
        adapter.on("error", () => {}); // non-data listener survives the targeted removal
        tls.resolveRead(bytes("x"));
        await tick();

        adapter.removeAllListeners("data");
        tls.resolveRead(bytes("y"));
        await tick();
        await tick();
        expect(seen).toEqual(["x"]);
        expect(await bounded(adapter.read(), "queued reader copy")).toEqual(bytes("x"));
        expect(await bounded(adapter.read(), "retained read")).toEqual(bytes("y"));
    });

    it("pump failure: tls.read() rejection stops the pump for good, rejects pending reads, and delivers the terminal error exactly once", async () => {
        const tls = new ScriptedTls();
        const adapter = new TlsTransportAdapter(tls);
        const seen: string[] = [];
        const errors: unknown[] = [];
        adapter.on("data", (chunk) => {
            seen.push(text(chunk));
        });
        adapter.on("error", (err) => {
            errors.push(err);
        });

        const waiting = bounded(adapter.read(), "push-mode read");
        const failure = new Error("record stream broken");
        const closes: unknown[] = [];
        adapter.on("close", (hadError) => {
            closes.push(hadError);
        });
        tls.rejectRead(failure);
        // Handle the rejection in the same tick it is created — an unawaited
        // tick here would let Node flag the unhandled rejection first.
        await expect(waiting).rejects.toBe(failure); // pending read() woken, not hung
        // Terminal sequence for a silent pump failure: "error" once, then
        // "close" once with hadError — the close is what wakes push consumers
        // (HTTP/1.1 does not listen for "error").
        expect(errors).toEqual([failure]);
        expect(closes).toEqual([true]);

        // The pump never restarts on its own: no listener removal/re-attach
        // dance needed — no further tls.read() calls are issued.
        await tick();
        expect(tls.readCallCount).toBe(1);
        expect(seen).toEqual([]);
    });

    it("forwarded error AND close after a pump failure are both suppressed (never a second terminal event)", async () => {
        const tls = new ScriptedTls();
        const adapter = new TlsTransportAdapter(tls);
        const errors: unknown[] = [];
        const closes: unknown[] = [];
        const seen: string[] = [];
        adapter.on("error", (err) => {
            errors.push(err);
        });
        adapter.on("close", (hadError) => {
            closes.push(hadError);
        });
        adapter.on("data", (chunk) => {
            seen.push(text(chunk));
        });

        tls.rejectRead(new Error("pump failure"));
        await tick();
        expect(errors).toHaveLength(1);
        expect(closes).toEqual([true]);
        // Real stacks commonly forward a close right after the failure
        // (server FIN after a fatal alert) — the TcpTransport shape. The
        // adapter's sequence is already complete: suppress both duplicates.
        tls.emit("error", new TlsError("late forwarded error"));
        tls.emit("close");
        await tick();
        expect(errors).toHaveLength(1);
        expect(closes).toEqual([true]); // exactly one close
        expect(seen).toEqual([]); // dead pump delivered nothing
    });

    it("a pump failure after a forwarded TLS 'error' contributes the mandatory closing event", async () => {
        const tls = new ScriptedTls();
        const adapter = new TlsTransportAdapter(tls);
        const errors: unknown[] = [];
        const closes: unknown[] = [];
        adapter.on("error", (err) => {
            errors.push(err);
        });
        adapter.on("close", (hadError) => {
            closes.push(hadError);
        });
        adapter.on("data", () => {});

        tls.emit("error", new TlsError("forwarded first"));
        await tick();
        expect(errors).toHaveLength(1);
        expect(closes).toEqual([]); // error alone is not terminal for consumers

        tls.rejectRead(new Error("pump failure afterwards"));
        await tick();
        await tick();
        expect(errors).toHaveLength(1); // deduplicated — still exactly one
        expect(closes).toEqual([true]); // the sequence's one close, from the pump
        expect(tls.readCallCount).toBe(1); // pump dead: no re-read after the failure
    });

    it("a forwarded close first, then a pump rejection: exactly one close, no error, readers still woken", async () => {
        const tls = new ScriptedTls();
        const adapter = new TlsTransportAdapter(tls);
        const errors: unknown[] = [];
        const closes: unknown[] = [];
        adapter.on("error", (err) => {
            errors.push(err);
        });
        adapter.on("close", (hadError) => {
            closes.push(hadError);
        });
        adapter.on("data", () => {});

        const waiting = bounded(adapter.read(), "read at forwarded close");
        tls.emit("close"); // the one close — forwarded (clean close shape)
        await expect(waiting).rejects.toThrow("TLS transport closed while a read was pending");
        expect(closes).toEqual([false]);
        expect(errors).toEqual([]);

        // The pump's in-flight read then rejects (silent path): the sequence
        // is already complete, so nothing further may be emitted.
        tls.rejectRead(new Error("post-close rejection"));
        await tick();
        await tick();
        expect(closes).toEqual([false]); // never a second close
        expect(errors).toEqual([]); // and no error after close
    });

    it("a forwarded error followed by a forwarded close emits error once then close once", async () => {
        const tls = new ScriptedTls();
        const adapter = new TlsTransportAdapter(tls);
        const errors: unknown[] = [];
        const closes: unknown[] = [];
        adapter.on("error", (err) => {
            errors.push(err);
        });
        adapter.on("close", (hadError) => {
            closes.push(hadError);
        });
        adapter.on("data", () => {});

        tls.emit("error", new TlsError("alert"));
        await tick();
        expect(errors).toHaveLength(1);
        expect(closes).toEqual([]);

        tls.emit("close"); // completes the sequence — the one close
        await tick();
        expect(errors).toHaveLength(1);
        expect(closes).toEqual([false]);
    });

    it("silent read rejection emits the ordered sequence [error, close]", async () => {
        const tls = new ScriptedTls();
        const adapter = new TlsTransportAdapter(tls);
        const order: string[] = [];
        adapter.on("error", () => {
            order.push("error");
        });
        adapter.on("close", () => {
            order.push("close");
        });
        adapter.on("data", () => {});

        tls.rejectRead(new Error("silent stream death"));
        await tick();
        // Exactly two events, error first, close always last.
        expect(order).toEqual(["error", "close"]);
    });

    it("forwarded error, pump rejection, forwarded close: one error, one close, error first", async () => {
        const tls = new ScriptedTls();
        const adapter = new TlsTransportAdapter(tls);
        const order: string[] = [];
        adapter.on("error", () => {
            order.push("error");
        });
        adapter.on("close", () => {
            order.push("close");
        });
        adapter.on("data", () => {});

        tls.emit("error", new TlsError("alert")); // the one error
        await tick();
        tls.rejectRead(new Error("pump failure")); // contributes the one close
        await tick();
        tls.emit("close"); // real-stack FIN afterwards — suppressed duplicate
        await tick();

        expect(order).toEqual(["error", "close"]);
    });

    it("forwarded close, then pump rejection: exactly one close, no error", async () => {
        const tls = new ScriptedTls();
        const adapter = new TlsTransportAdapter(tls);
        const order: string[] = [];
        adapter.on("error", () => {
            order.push("error");
        });
        adapter.on("close", () => {
            order.push("close");
        });
        adapter.on("data", () => {});

        tls.emit("close"); // the one close — forwarded (clean shape)
        await tick();
        tls.rejectRead(new Error("post-close pump rejection")); // emits nothing
        await tick();
        await tick();

        expect(order).toEqual(["close"]);
    });

    it("re-attaching while the pump is still draining its in-flight read starts no second pump", async () => {
        const tls = new ScriptedTls();
        const adapter = new TlsTransportAdapter(tls);
        const first: string[] = [];
        const second: string[] = [];
        const firstListener = (chunk: unknown): void => {
            first.push(text(chunk));
        };
        const secondListener = (chunk: unknown): void => {
            second.push(text(chunk));
        };
        adapter.on("data", firstListener);
        tls.resolveRead(bytes("a"));
        await tick(); // read #2 now in flight

        // Remove while read #2 is outstanding, then re-attach BEFORE it
        // resolves: the still-running pump must serve the new listener itself.
        adapter.off("data", firstListener);
        adapter.on("data", secondListener);
        tls.resolveRead(bytes("b"));
        await tick();

        expect(first).toEqual(["a"]);
        expect(second).toEqual(["b"]);
        // Two delivered payloads plus exactly ONE outstanding pump read — a
        // second pump would have issued its own read on the re-attach (4+).
        expect(tls.readCallCount).toBe(3);
    });

    it("re-attaching a listener after a pump failure does not restart the pump", async () => {
        const tls = new ScriptedTls();
        const adapter = new TlsTransportAdapter(tls);
        const seen: string[] = [];
        const listener = (chunk: unknown): void => {
            seen.push(text(chunk));
        };
        adapter.on("data", listener);
        tls.rejectRead(new Error("stream broken"));
        await tick();

        adapter.on("data", (chunk) => {
            seen.push(text(chunk));
        }); // fresh listener — a restart here would re-pump a broken stream
        await tick();
        await tick();
        expect(tls.readCallCount).toBe(1); // no further tls.read() calls
        expect(seen).toEqual([]);
    });

    it("a throwing 'data' listener surfaces exactly one terminal error instead of an unhandled rejection", async () => {
        const tls = new ScriptedTls();
        const adapter = new TlsTransportAdapter(tls);
        const errors: unknown[] = [];
        adapter.on("error", (err) => {
            errors.push(err);
        });
        adapter.on("data", () => {
            throw new Error("listener bug");
        });

        tls.resolveRead(bytes("boom"));
        await tick();
        expect(errors).toHaveLength(1); // the listener's throw, delivered once
        await tick();
        expect(tls.readCallCount).toBe(1); // pump dead — no restart, no repeat
    });

    it("a push-mode read pending when the last listener leaves is served from the retained payload", async () => {
        const tls = new ScriptedTls();
        const adapter = new TlsTransportAdapter(tls);
        const listener = (): void => {};
        adapter.on("data", listener);

        // Reader waiting BEFORE the listener leaves: the retained in-flight
        // payload must wake it (never hang).
        const waiting = bounded(adapter.read(), "waiter at pump stop");
        adapter.off("data", listener);
        tls.resolveRead(bytes("kept"));
        await tick();
        expect(await waiting).toEqual(bytes("kept"));
        expect(adapter.listenerCount("data")).toBe(0);
    });

    it("attaching a 'data' listener to an adapter whose TLS connection is already closed neither starts the pump nor throws", () => {
        const tls = new ScriptedTls();
        tls.setState({ state: "closed", reason: { kind: "close_notify" } });
        const adapter = new TlsTransportAdapter(tls);
        const seen: string[] = [];
        expect(() => {
            adapter.on("data", (chunk) => {
                seen.push(text(chunk));
            });
        }).not.toThrow();
        expect(tls.readCallCount).toBe(0); // no pump
        expect(seen).toEqual([]);
    });

    it("pull → push switch with a passthrough read pending: the two consumers receive disjoint, ordered, complete data", async () => {
        const tls = new ScriptedTls();
        const adapter = new TlsTransportAdapter(tls);
        const readerChunks: string[] = [];
        const listenerChunks: string[] = [];

        // Pull-mode read in flight when the first "data" listener attaches.
        const passthrough = bounded(adapter.read(), "passthrough read");
        expect(tls.readCallCount).toBe(1);
        adapter.on("data", (chunk) => {
            listenerChunks.push(text(chunk));
        });

        tls.resolveRead(bytes("P1"));
        readerChunks.push(text(await passthrough)); // the pending caller keeps its own record
        await tick();
        expect(tls.readCallCount).toBe(2); // pump issued its OWN read, did not steal P1

        tls.resolveRead(bytes("P2"));
        await tick();

        expect(listenerChunks).toEqual(["P2"]); // listener never sees P1
        expect(readerChunks).toEqual(["P1"]);
        // Disjoint halves whose union is the complete ordered stream.
        expect([...readerChunks, ...listenerChunks]).toEqual(["P1", "P2"]);
    });
});

describe("TlsTransportAdapter — push-mode reads across terminal events", () => {
    it("a push-mode read pending when the TLS connection closes rejects instead of hanging", async () => {
        const tls = new ScriptedTls();
        const adapter = new TlsTransportAdapter(tls);
        const seen: string[] = [];
        adapter.on("data", (chunk) => {
            seen.push(text(chunk));
        });

        const waiting = bounded(adapter.read(), "read at close time");
        tls.emit("close");
        // Handle the rejection immediately — no tick before the expect, or the
        // rejection window would be flagged as unhandled.
        await expect(waiting).rejects.toThrow("TLS transport closed while a read was pending");
        expect(seen).toEqual([]);
    });
});
