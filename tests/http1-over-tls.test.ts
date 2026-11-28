/**
 * Composition regression test — HTTP/1.1 over TLS end to end, no mocks.
 *
 * The production defect (0.2.26): `TlsTransportAdapter` only forwarded
 * close/error events and never delivered decrypted records to "data"
 * listeners, while `Http1ConnectionImpl` is exclusively push-driven
 * (transport.on("data", …), it never calls transport.read()). Every https
 * request whose ALPN selected http/1.1 (or that had no ALPN) hung until the
 * pool timeout.
 *
 * The 0.2.27 review blocker this file also guards: Http1ConnectionImpl wakes
 * its pending response read ONLY on "close" (it never listens for "error"),
 * so a silent TLS death — tls.read() rejecting without the TLS connection
 * emitting anything — must make the adapter complete the terminal sequence
 * with its own "close". Shapes A/B/C below are the exact scenarios the
 * reviewer proved to hang before that fix, and NONE of them calls
 * tls.emit(…): the rejection alone must settle the request. Every await is
 * bounded (see helpers/bounded.ts) so a regression fails fast instead of
 * hitting the test timeout, and failures are matched by error type/kind.
 */

import { describe, expect, it } from "vitest";
import { connectHttp1, ConnectionClosedError, type Http1Connection, type HttpRequest } from "@browsercore/http1";
import type { Transport } from "@browsercore/transport";
import { adaptTlsToTransport } from "../src/tls-adapter.js";
import { bounded, tick } from "./helpers/bounded.js";
import { ScriptedTls } from "./helpers/scripted-tls.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function getRequest(): HttpRequest {
    return {
        method: "GET",
        url: "/",
        headers: new Map([["host", "example.com"]]),
        body: { kind: "empty" },
    };
}

/**
 * Feed `parts` as consecutive TLS records. The pump issues its next
 * tls.read() only after processing the previous payload — let that
 * continuation run before feeding the next record (models record arrival
 * timing).
 */
async function resolveResponse(tls: ScriptedTls, parts: string[]): Promise<void> {
    for (const part of parts) {
        tls.resolveRead(encoder.encode(part));
        await tick();
    }
}

/** Collect the adapter's terminal events for sequence assertions. */
function collectTerminal(transport: Transport): { errors: unknown[]; closes: unknown[] } {
    const errors: unknown[] = [];
    const closes: unknown[] = [];
    transport.on("error", (err) => {
        errors.push(err);
    });
    transport.on("close", (hadError) => {
        closes.push(hadError);
    });
    return { errors, closes };
}

/**
 * Assert the bounded promise settled within the bound with the HTTP/1.1
 * connection-closed failure — matched by type and kind, never by message
 * text (matching on message would pass for any unrelated Error).
 */
async function expectClosedWithin(promise: Promise<unknown>, label: string): Promise<void> {
    let failure: unknown;
    try {
        await bounded(promise, label);
        failure = undefined;
    } catch (caught) {
        failure = caught;
    }
    expect(failure).toBeInstanceOf(ConnectionClosedError);
    expect((failure as ConnectionClosedError).kind).toBe("ConnectionClosedError");
}

describe("HTTP/1.1 over TLS — real adapter + real Http1ConnectionImpl", () => {
    it("delivers a response split across TLS records (mid-header, mid-body) and reuses the keep-alive connection", async () => {
        const tls = new ScriptedTls();
        const transport = adaptTlsToTransport(tls);

        // REAL connectHttp1: its constructor attaches transport.on("data", …),
        // which starts the adapter pump. No mocks on either layer.
        const conn: Http1Connection = await bounded(connectHttp1({ transport }), "connectHttp1");
        expect(tls.readCallCount).toBe(1); // pump owns reading from the first attach

        // --- Request 1: response fragmented across three TLS records. --------
        const firstResponse = bounded(conn.request(getRequest()), "first request");
        await tick();
        expect(tls.writes).toHaveLength(1); // the serialized request hit the wire
        await resolveResponse(tls, [
            "HTTP/1.1 200 OK\r\nserver: scripted\r\ncontent-le", // cut mid header line
            "ngth: 5\r\ncontent-type: text/plain\r\n\r\nHel", // cut mid body
            "lo",
        ]);
        const response = await firstResponse;
        expect(response.statusCode).toBe(200);
        expect(response.statusText).toBe("OK");
        expect(response.headers.get("content-length")).toBe("5");
        expect(response.headers.get("content-type")).toBe("text/plain");
        expect(decoder.decode(response.body)).toBe("Hello");

        // --- Request 2: keep-alive reuse over the SAME transport. -----------
        const secondResponse = bounded(conn.request(getRequest()), "second request");
        await tick();
        expect(tls.writes).toHaveLength(2);
        await resolveResponse(tls, ["HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nhi"]);
        const reused = await secondResponse;
        expect(reused.statusCode).toBe(200);
        expect(decoder.decode(reused.body)).toBe("hi");
    });

    it("shape A — silent read rejection with zero response bytes settles the in-flight request", async () => {
        const tls = new ScriptedTls();
        const transport = adaptTlsToTransport(tls);
        const terminal = collectTerminal(transport);
        const conn: Http1Connection = await bounded(connectHttp1({ transport }), "connectHttp1");

        const response = conn.request(getRequest());
        await tick();
        expect(tls.writes).toHaveLength(1); // request written, nothing came back

        // The ONLY failure signal: the pump's tls.read() rejects. No
        // tls.emit(…) anywhere — the adapter's own terminal sequence must
        // wake the HTTP layer.
        tls.rejectRead(new Error("transport died mid-stream"));
        await expectClosedWithin(response, "shape A in-flight request");

        // Terminal sequence: error once, then the adapter's own close with
        // hadError — always last, exactly once.
        expect(terminal.errors).toHaveLength(1);
        expect(terminal.closes).toEqual([true]);
    });

    it("shape B — silent close_notify (state closed without an event) then rejection settles the request", async () => {
        const tls = new ScriptedTls();
        const transport = adaptTlsToTransport(tls);
        const terminal = collectTerminal(transport);
        const conn: Http1Connection = await bounded(connectHttp1({ transport }), "connectHttp1");

        const response = conn.request(getRequest());
        await tick();
        expect(tls.writes).toHaveLength(1);

        // The real close_notify shape: the TLS connection transitions its
        // state silently (no "close" event — the real layer emits that only
        // on LOCAL close), and the follow-up read then rejects.
        tls.setState({ state: "closed", reason: { kind: "close_notify" } });
        expect(tls.pendingReadCount).toBeGreaterThan(0); // pump read outstanding
        tls.rejectRead(new Error("post-close_notify read failure"));
        await expectClosedWithin(response, "shape B in-flight request");
        expect(terminal.errors).toHaveLength(1);
        expect(terminal.closes).toEqual([true]);
    });

    it("shape C — full response served, keep-alive request written, then silent rejection settles the next request", async () => {
        const tls = new ScriptedTls();
        const transport = adaptTlsToTransport(tls);
        const terminal = collectTerminal(transport);
        const conn: Http1Connection = await bounded(connectHttp1({ transport }), "connectHttp1");

        // First request completes normally.
        const firstResponse = bounded(conn.request(getRequest()), "first request");
        await tick();
        await resolveResponse(tls, ["HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nhi"]);
        expect((await firstResponse).statusCode).toBe(200);

        // The keep-alive follow-up is on the wire when the TLS stream dies
        // silently — this is the request the pump's failure must settle.
        const reused = conn.request(getRequest());
        await tick();
        expect(tls.writes).toHaveLength(2);
        tls.rejectRead(new Error("keep-alive stream died"));
        await expectClosedWithin(reused, "shape C keep-alive request");
        expect(terminal.errors).toHaveLength(1);
        expect(terminal.closes).toEqual([true]);
    });

    it("a TLS close forwarded first reaches listeners exactly once and still settles an in-flight request", async () => {
        const tls = new ScriptedTls();
        const transport = adaptTlsToTransport(tls);
        const terminal = collectTerminal(transport);
        const conn: Http1Connection = await bounded(connectHttp1({ transport }), "connectHttp1");

        const response = conn.request(getRequest());
        await tick();
        expect(tls.writes).toHaveLength(1);

        // The TLS connection itself reports the close first (the clean-close
        // shape): exactly one close reaches the adapter's listeners, and the
        // HTTP layer settles without any pump failure at all.
        tls.emit("close");
        await expectClosedWithin(response, "close-first in-flight request");
        expect(terminal.closes).toEqual([false]); // exactly one, forwarded
        expect(terminal.errors).toEqual([]);
    });
});
