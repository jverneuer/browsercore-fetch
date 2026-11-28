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
 * This file wires the REAL `TlsTransportAdapter` around a scripted fake
 * `TlsConnection` and hands it to the REAL `connectHttp1` from
 * @browsercore/http1 — neither layer is mocked — so the defect and its fix
 * are observed exactly where they live. Every await is bounded (see
 * helpers/bounded.ts) so a regression fails fast instead of hitting the test
 * timeout.
 */

import { describe, expect, it } from "vitest";
import { connectHttp1, ConnectionClosedError, type Http1Connection, type HttpRequest } from "@browsercore/http1";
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
 * Script one complete HTTP/1.1 response split across several TLS records —
 * cut in the middle of the `content-length` header line and in the middle of
 * the body — exactly the kind of fragmentation the pump must reassemble in
 * order for the parser.
 */
async function resolveResponse(tls: ScriptedTls, parts: string[]): Promise<void> {
    for (const part of parts) {
        tls.resolveRead(encoder.encode(part));
        // The pump issues its next tls.read() only after processing the
        // previous payload — let that continuation run before feeding the
        // next record (models record arrival timing).
        await tick();
    }
}

describe("HTTP/1.1 over TLS — real adapter + real Http1ConnectionImpl", () => {
    it("delivers a response split across TLS records (mid-header, mid-body), then reuses the keep-alive connection, then surfaces the close", async () => {
        const tls = new ScriptedTls();
        const transport = adaptTlsToTransport(tls);
        const errors: unknown[] = [];
        transport.on("error", (err) => {
            errors.push(err);
        });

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

        // --- Request 3: the pump's tls.read() rejects — no hang. ------------
        const failure = new Error("record stream broken mid-frame");
        const thirdResponse = bounded(conn.request(getRequest()), "third request");
        await tick();
        expect(tls.writes).toHaveLength(3); // the failure hits AFTER request 3 is on the wire
        tls.rejectRead(failure);
        await tick();
        // Exactly one terminal error reaches adapter listeners for the failure.
        expect(errors).toEqual([failure]);
        // The TLS connection then reports closed (forwarded) — the connection
        // reports closed and the in-flight request rejects instead of hanging.
        tls.emit("close");
        await expect(thirdResponse).rejects.toThrowError(ConnectionClosedError);
    });
});
