/**
 * Stale-connection resend — budget mechanics at the client level.
 *
 * The connection-error budget is capped at MAX_RESENDS_ON_CONNECTION_ERRORS
 * (Chromium's historical kMaxRetryAttemptsOnConnectionErrors = 50 — see
 * src/retry.ts for why the cap is kept). In real pools the loop is
 * self-limiting (a resend lands on a FRESH connection, which is never
 * "reused", so the reuse predicate ends it after one resend) — that
 * self-limiting is proven by tests/stale-connection-retry.test.ts. To watch
 * the CAP itself engage, this file scripts a pool whose EVERY take hands out
 * a "reused" connection that dies before any response: the dispatch then
 * resends the maximum number of times and surfaces the (N+1)-th failure.
 */
import { describe, expect, it, vi } from "vitest";
import { ConnectionClosedError, type Http1ConnectionId } from "@browsercore/http1";
import type { Transport } from "@browsercore/transport";
import { stubEvents } from "./helpers/test-platform.js";
import { createClient } from "../src/client.js";
import { FetchError } from "../src/errors.js";
import { MAX_RESENDS_ON_CONNECTION_ERRORS, REQUEST_RESEND_EVENT, type RequestResendEvent } from "../src/index.js";
import { bounded } from "./helpers/bounded.js";

// Client-level pool mock: every createClient() in this file gets a scripted
// pool (the seam client-h2.test.ts uses — see that file for why).
const fakePool = {
    getConnection: vi.fn(),
    release: vi.fn(),
    teardown: vi.fn(),
    drain: vi.fn().mockResolvedValue(undefined),
};

vi.mock("../src/pool.js", () => ({
    createPool: () => fakePool,
}));

describe("stale connection resend — connection-error budget loop", () => {
    it("every attempt landing on a reused, dying connection stops at the named cap: exactly 50 resends, then the error surfaces", async () => {
        // A never-touched Transport stand-in — the pool is mocked, nothing
        // reads the transport (only closePooled touches conn on drain).
        const transport: Transport = {
            id: "loop-scripted-transport" as Transport["id"],
            state: { state: "open" },
            on: () => {},
            once: () => {},
            off: () => {},
            removeListener: () => {},
            emit: () => false,
            listenerCount: () => 0,
            removeAllListeners: () => {},
            write: () => Promise.resolve(),
            read: () => new Promise<Uint8Array>(() => {}),
            close: () => Promise.resolve(),
        };

        let takes = 0;
        fakePool.getConnection.mockReset();
        fakePool.getConnection.mockImplementation(async () => {
            takes += 1;
            const conn = {
                id: `loop-conn-${takes}` as Http1ConnectionId,
                state: { state: "idle" },
                // EVERY take dies with the typed close the http1 layer really
                // raises: ConnectionClosedError, bytesReceived 0 — the
                // classifier's connection-error class.
                request: () => Promise.reject(new ConnectionClosedError(0)),
                close: () => Promise.resolve(),
            };
            // EVERY take is "reused": the loop precondition holds forever, so
            // only the budget can end the loop.
            return { protocol: "http1" as const, id: conn.id, conn, transport, reused: true };
        });

        const events = stubEvents();
        const resends: RequestResendEvent[] = [];
        events.on(REQUEST_RESEND_EVENT, (payload: unknown) => {
            resends.push(payload as RequestResendEvent);
        });
        const client = createClient({ events, tls: { certificateVerification: "none" } });
        try {
            const err = await bounded(client.fetch("http://example.com/loop"), "budget cap to engage").catch((e: unknown) => e);
            expect(err).toBeInstanceOf(FetchError);
            expect((err as FetchError).cause).toBeInstanceOf(ConnectionClosedError);
            // The cap: attempt 1 + MAX_RESENDS_ON_CONNECTION_ERRORS resends;
            // the next failure surfaces (takes = attempts = cap + 1).
            expect(takes).toBe(MAX_RESENDS_ON_CONNECTION_ERRORS + 1);
            expect(resends).toHaveLength(MAX_RESENDS_ON_CONNECTION_ERRORS);
            // Every failed attempt tore its dead connection down before the
            // next take (the dead transport is never written to again).
            expect(fakePool.teardown).toHaveBeenCalledTimes(MAX_RESENDS_ON_CONNECTION_ERRORS + 1);
        } finally {
            await client.close();
        }
    });
});
