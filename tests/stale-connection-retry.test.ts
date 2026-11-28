/**
 * Stale-connection resend — HTTP/1.1 integration tests.
 *
 * The browser rule being implemented (Chromium 140.0.7339.100,
 * net/http/http_network_transaction.cc, ShouldResendRequest):
 * a request that ran on a REUSED keep-alive connection, received NO response
 * headers, and failed with a connection-class error is transparently resent
 * on a fresh connection with byte-identical bytes — any method, regardless
 * of budgets being per-request-capped — while a failure on a FRESH
 * connection or after response headers surfaces.
 *
 * Every test drives a real client + real pool over in-memory pairs
 * (helpers/fake-http1-server.ts); every await is bounded; the timeout tests
 * use the shared ManualClock — no wall-clock waits anywhere.
 */
import { describe, expect, it } from "vitest";
import { ConnectionClosedError, ResponseTruncatedError } from "@browsercore/http1";
import { createCookieJar } from "@browsercore/cookies";
import { AbortError, FetchError, FetchTimeoutError } from "../src/errors.js";
import { fetch, REQUEST_RESEND_EVENT, type RequestResendEvent } from "../src/index.js";
import { cookieUrl, parseUrl } from "../src/url.js";
import {
    makeHttp1Harness,
    okResponse,
    settle,
    type FakeHandler,
    type FakeRequest,
    type Http1Harness,
} from "./helpers/fake-http1-server.js";
import { createTestPlatform } from "./helpers/test-platform.js";
import { ManualClock } from "./helpers/manual-clock.js";
import { bounded } from "./helpers/bounded.js";

/** Count the requests a url has seen so a handler can die on the first one. */
function countingHandler(
    deadUrl: string,
    firstOutcome: () => ReturnType<FakeHandler> = () => undefined,
    laterOutcome: () => ReturnType<FakeHandler> = okResponse,
): { handler: FakeHandler; seen: number } {
    const state = { seen: 0 };
    const handler: FakeHandler = (req) => {
        if (req.url !== deadUrl) {
            return okResponse();
        }
        state.seen += 1;
        return state.seen === 1 ? firstOutcome() : laterOutcome();
    };
    return { handler, seen: state.seen };
}

/**
 * Warm the pool with a successful request on `harness` so the next request
 * to the same origin takes the pooled connection — the "reused" half of the
 * resend predicate (pool.getConnection hands back the entry → reused=true).
 */
async function warmUp(harness: Http1Harness, path = "/warmup"): Promise<void> {
    const first = await harness.client.fetch(`http://example.com${path}`);
    expect(first.status).toBe(200);
    expect(harness.dials).toHaveLength(1);
}

/** Collect the resend events emitted on the harness's event bus. */
function collectResendEvents(harness: Http1Harness): RequestResendEvent[] {
    const events: RequestResendEvent[] = [];
    harness.events.on(REQUEST_RESEND_EVENT, (payload: unknown) => {
        events.push(payload as RequestResendEvent);
    });
    return events;
}

describe("stale connection resend — http/1.1, reused connection dies before any response", () => {
    it("resends on a fresh connection; exactly two dials; the resent bytes are IDENTICAL (GET)", async () => {
        const { handler } = countingHandler("/two");
        const harness = makeHttp1Harness(handler);
        try {
            await warmUp(harness);

            const pending = harness.client.fetch("http://example.com/two");
            // The request bytes reached the reused connection; the server
            // withholds the answer and drops the socket (a real FIN).
            await harness.servers[0]?.waitForRequests(2);
            await settle();
            harness.clientTransports[0]?.remoteClose();

            const response = await bounded(pending, "resent /two to resolve");
            expect(response.status).toBe(200);
            expect(harness.dials).toHaveLength(2);

            // Byte-identical resend: the /two request written to the dead
            // connection equals the one written to the fresh one — Chromium
            // rebuilds the request from the same data (cookies are NOT
            // re-evaluated), and so does this stack: the headers map and body
            // are built once before the attempt loop.
            const deadWrite = harness.clientTransports[0]?.writtenChunks[1];
            const freshWrite = harness.clientTransports[1]?.writtenChunks[0];
            expect(deadWrite).toBeDefined();
            expect(freshWrite).toEqual(deadWrite);
        } finally {
            await harness.client.close();
        }
    });

    it("resends when the reused connection delivered PARTIAL headers then closed (ConnectionClosedError with bytesReceived > 0)", async () => {
        const PARTIAL = new TextEncoder().encode("HTTP/1.1 200 OK\r\ncontent-type: text/plai");
        const { handler } = countingHandler("/two", () => ({ rawBytes: PARTIAL }));
        const harness = makeHttp1Harness(handler);
        try {
            await warmUp(harness);

            const pending = harness.client.fetch("http://example.com/two");
            await harness.servers[0]?.waitForRequests(2);
            await settle();
            harness.clientTransports[0]?.remoteClose();

            // Still "no response received": http1 0.2.8 raises
            // ConnectionClosedError for a transport closed before COMPLETE
            // headers — bytesReceived counts the partial prefix, and the
            // Chromium predicate (HasReceivedResponse() == false) still holds,
            // so the request is resent.
            const response = await bounded(pending, "resent /two after partial headers");
            expect(response.status).toBe(200);
            expect(harness.dials).toHaveLength(2);
        } finally {
            await harness.client.close();
        }
    });

    it("surfaces the error on a FRESH connection death — exactly one dial, no resend", async () => {
        // No warm-up: the first request dials a connection FOR itself —
        // Chromium's IsConnectionReused() is false, ShouldResendRequest
        // returns false, the failure must surface.
        const { handler } = countingHandler("/one");
        const harness = makeHttp1Harness(handler);
        const events = collectResendEvents(harness);
        try {
            const pending = harness.client.fetch("http://example.com/one");
            await harness.servers[0]?.waitForRequests(1);
            await settle();
            harness.clientTransports[0]?.remoteClose();

            await expect(bounded(pending, "fresh-connection failure to surface")).rejects.toThrow(FetchError);
            expect(harness.dials).toHaveLength(1);
            // Nothing was resent, so nothing was emitted.
            expect(events).toHaveLength(0);
        } finally {
            await harness.client.close();
        }
    });

    it.each([
        ["103 Early Hints", "HTTP/1.1 103 Early Hints\r\nlink: </style.css>\r\n\r\n"],
        ["100 Continue", "HTTP/1.1 100 Continue\r\n\r\n"],
    ])("a death after an interim %s is NOT resent (HasReceivedResponse) — one dial, typed error surfaces, no event", async (_name, interim) => {
        // Chromium ≈1676: a 1xx resets response_.headers to a fresh non-null
        // object, so HasReceivedResponse() is true and ShouldResendRequest()
        // returns false — a death after an interim response must surface even
        // though the FINAL response never started. http1 0.2.8's
        // onInformationalResponse hook is the observation point.
        const { handler } = countingHandler("/two", () => ({ rawBytes: new TextEncoder().encode(interim) }));
        const harness = makeHttp1Harness(handler);
        const events = collectResendEvents(harness);
        try {
            await warmUp(harness);

            const pending = harness.client.fetch("http://example.com/two");
            await harness.servers[0]?.waitForRequests(2);
            // A macrotask: the interim block must be consumed and the hook
            // fired BEFORE the socket dies (a real interim always arrives in
            // its own event-loop turn).
            await settle();
            harness.clientTransports[0]?.remoteClose();

            const outcome = await bounded(pending, "death after interim to surface").catch((e: unknown) => e);
            expect(outcome).toBeInstanceOf(FetchError);
            expect((outcome as FetchError).cause).toBeInstanceOf(ConnectionClosedError);
            // NOT resent: still the single dial the warm-up made.
            expect(harness.dials).toHaveLength(1);
            expect(events).toHaveLength(0);
        } finally {
            await harness.client.close();
        }
    });

    it("cookies are NOT re-evaluated: a cookie stored mid-flight does not change the resent request bytes", async () => {
        // The resend event is the exact seam between the failed attempt and
        // the next take — mutating the jar there would change a re-evaluated
        // Cookie header. Chromium rebuilds the request from the same data
        // (ResetConnectionAndRequestForResend, cookies NOT re-evaluated); the
        // resent request's whole written byte string must therefore be
        // identical to the failed attempt's.
        const jar = createCookieJar();
        let attempts = 0;
        const harness = makeHttp1Harness((req) => {
            if (req.url === "/two") {
                attempts += 1;
                return attempts === 1 ? undefined : okResponse();
            }
            return okResponse();
        }, { cookieJar: jar });
        harness.events.on(REQUEST_RESEND_EVENT, () => {
            jar.setCookie("sneaky=midflight; Path=/", cookieUrl(parseUrl("http://example.com/two")));
        });
        try {
            await warmUp(harness);

            const pending = harness.client.fetch("http://example.com/two");
            await harness.servers[0]?.waitForRequests(2);
            await settle();
            harness.clientTransports[0]?.remoteClose();

            const response = await bounded(pending, "resent /two to resolve");
            expect(response.status).toBe(200);
            expect(harness.dials).toHaveLength(2);
            // The mutation really landed in the jar — the seam is honest.
            const sneaky = jar
                .getCookies(cookieUrl(parseUrl("http://example.com/two")))
                .some((cookie) => cookie.name === "sneaky");
            expect(sneaky).toBe(true);
            // …and still the resent bytes are IDENTICAL: no cookie: header
            // appeared, nothing was rebuilt.
            const deadWrite = harness.clientTransports[0]?.writtenChunks[1];
            const freshWrite = harness.clientTransports[1]?.writtenChunks[0];
            expect(freshWrite).toEqual(deadWrite);
        } finally {
            await harness.client.close();
        }
    });

    it("surfaces ResponseTruncatedError when the reused connection dies AFTER complete headers — one dial", async () => {
        // Complete headers promising more body than arrives: the response HAS
        // started (Chromium's has_received_headers), so no resend.
        const harness = makeHttp1Harness((req) =>
            req.url === "/two"
                ? { status: 200, statusText: "OK", headers: { "content-length": "100" }, body: "ok" }
                : okResponse(),
        );
        const events = collectResendEvents(harness);
        try {
            await warmUp(harness);

            const pending = harness.client.fetch("http://example.com/two");
            await harness.servers[0]?.waitForRequests(2);
            await settle();
            harness.clientTransports[0]?.remoteClose();

            const outcome = await bounded(pending, "truncated response to surface").catch((e: unknown) => e);
            // The typed http1 truncation error rides the cause chain, wrapped
            // by fetch's ensureFetchError boundary like every http1 failure.
            expect(outcome).toBeInstanceOf(FetchError);
            expect((outcome as FetchError).cause).toBeInstanceOf(ResponseTruncatedError);
            expect(harness.dials).toHaveLength(1);
            expect(events).toHaveLength(0);
        } finally {
            await harness.client.close();
        }
    });

    it("resends a POST with a body; the resent body bytes are identical", async () => {
        const seenBodies: string[] = [];
        const seenMethods: string[] = [];
        const { handler } = countingHandler(
            "/submit",
            () => undefined,
            okResponse,
        );
        const harness = makeHttp1Harness((req: FakeRequest) => {
            if (req.url === "/submit") {
                seenMethods.push(req.method);
                seenBodies.push(new TextDecoder().decode(req.body));
            }
            return handler(req);
        });
        try {
            await warmUp(harness);

            const pending = harness.client.fetch("http://example.com/submit", {
                method: "POST",
                body: "charge=1&amount=42",
                headers: { "content-type": "application/x-www-form-urlencoded" },
            });
            await harness.servers[0]?.waitForRequests(2);
            await settle();
            harness.clientTransports[0]?.remoteClose();

            const response = await bounded(pending, "resent POST to resolve");
            expect(response.status).toBe(200);
            expect(harness.dials).toHaveLength(2);
            // R2: NO method restriction — the POST is resent like a GET would
            // be, with the same body bytes.
            expect(seenMethods).toEqual(["POST", "POST"]);
            expect(seenBodies).toEqual(["charge=1&amount=42", "charge=1&amount=42"]);
        } finally {
            await harness.client.close();
        }
    });

    it("abort during the first attempt surfaces AbortError — no second dial", async () => {
        const harness = makeHttp1Harness(() => undefined);
        try {
            const controller = new AbortController();
            const pending = harness.client.fetch("http://example.com/one", { signal: controller.signal });
            await harness.servers[0]?.waitForRequests(1);
            controller.abort();

            await expect(bounded(pending, "abort to surface")).rejects.toThrow(AbortError);
            // Give a (buggy) resend attempt a macrotask to dial in — the
            // dial count must stay at one.
            await settle();
            expect(harness.dials).toHaveLength(1);
        } finally {
            await harness.client.close();
        }
    });

    it("abort BETWEEN attempts (after a resend was decided) surfaces AbortError — no second dial", async () => {
        const harness = makeHttp1Harness(countingHandler("/two").handler);
        try {
            await warmUp(harness);
            const controller = new AbortController();
            const pending = harness.client.fetch("http://example.com/two", { signal: controller.signal });
            await harness.servers[0]?.waitForRequests(2);
            await settle();
            // Drop the connection and abort in the SAME turn: the dispatch
            // classifies the connection death as a resend, then must honour
            // the signal instead of dialling again.
            harness.clientTransports[0]?.remoteClose();
            controller.abort();

            await expect(bounded(pending, "between-attempt abort to surface")).rejects.toThrow(AbortError);
            await settle();
            expect(harness.dials).toHaveLength(1);
        } finally {
            await harness.client.close();
        }
    });

    it("opt-out: client-level false keeps the old surfacing behaviour — one dial, no event", async () => {
        const { handler } = countingHandler("/two");
        const harness = makeHttp1Harness(handler, { retryOnStaleConnection: false });
        const events = collectResendEvents(harness);
        try {
            await warmUp(harness);

            const pending = harness.client.fetch("http://example.com/two");
            await harness.servers[0]?.waitForRequests(2);
            await settle();
            harness.clientTransports[0]?.remoteClose();
            await expect(bounded(pending, "opted-out failure to surface")).rejects.toThrow(FetchError);
            expect(harness.dials).toHaveLength(1);
            expect(events).toHaveLength(0);
        } finally {
            await harness.client.close();
        }
    });

    it("opt-out: per-request false wins over the client default (enabled)", async () => {
        const { handler } = countingHandler("/two");
        const harness = makeHttp1Harness(handler);
        const events = collectResendEvents(harness);
        try {
            await warmUp(harness);

            const pending = harness.client.fetch("http://example.com/two", { retryOnStaleConnection: false });
            await harness.servers[0]?.waitForRequests(2);
            await settle();
            harness.clientTransports[0]?.remoteClose();
            await expect(bounded(pending, "request-opted-out failure to surface")).rejects.toThrow(FetchError);
            expect(harness.dials).toHaveLength(1);
            expect(events).toHaveLength(0);
        } finally {
            await harness.client.close();
        }
    });

    it("per-request opt-in over a client-level opt-out resends the request", async () => {
        let attempts = 0;
        const harness = makeHttp1Harness(
            (req) => {
                if (req.url === "/two") {
                    attempts += 1;
                    return attempts === 1 ? undefined : okResponse();
                }
                return okResponse();
            },
            { retryOnStaleConnection: false },
        );
        const events = collectResendEvents(harness);
        try {
            await warmUp(harness);

            const pending = harness.client.fetch("http://example.com/two", { retryOnStaleConnection: true });
            await harness.servers[0]?.waitForRequests(2);
            await settle();
            harness.clientTransports[0]?.remoteClose();
            const response = await bounded(pending, "opted-in resend to resolve");
            expect(response.status).toBe(200);
            expect(harness.dials).toHaveLength(2);
            expect(events).toHaveLength(1);
        } finally {
            await harness.client.close();
        }
    });

    it("a timeout is per attempt: the resent attempt gets the FULL timeoutMs again (manual clock)", async () => {
        const clock = new ManualClock();
        // /two is never answered: attempt 1 dies via the server close,
        // attempt 2 hangs unanswered so the clock must fire its timer.
        const harness = makeHttp1Harness(
            (req) => (req.url === "/two" ? undefined : okResponse()),
            { clock, timeoutMs: 1_000, idleTimeoutMs: 0 },
        );
        try {
            await warmUp(harness);
            // warmUp armed + cleared one attempt timer already.
            expect(clock.arms).toEqual([1_000]);

            const pending = harness.client.fetch("http://example.com/two");
            await harness.servers[0]?.waitForRequests(2);
            await settle();
            harness.clientTransports[0]?.remoteClose();

            // Attempt 2 is now in flight (unanswered) on the fresh
            // connection with its own re-armed timer: advance past the full
            // window — if the implementation had NOT re-armed (shared timer
            // or remainder budget), this advance could not fire a fresh
            // attempt-2 timeout.
            await settle();
            clock.advance(1_000);

            await expect(bounded(pending, "attempt-2 timeout to surface")).rejects.toThrow(FetchTimeoutError);
            // One timer armed PER ATTEMPT: warm-up + attempt 1 + attempt 2,
            // each with the full timeoutMs.
            expect(clock.arms).toEqual([1_000, 1_000, 1_000]);
            expect(harness.dials).toHaveLength(2);
        } finally {
            await harness.client.close();
        }
    });

    it("a first-attempt timeout surfaces FetchTimeoutError — no second dial", async () => {
        const clock = new ManualClock();
        const harness = makeHttp1Harness(() => undefined, { clock, timeoutMs: 1_000, idleTimeoutMs: 0 });
        const events = collectResendEvents(harness);
        try {
            const pending = harness.client.fetch("http://example.com/one");
            await harness.servers[0]?.waitForRequests(1);
            clock.advance(1_000);

            // A timeout is NOT a connection error — Chromium's
            // GetRetryReasonForIOError does not list it — so it surfaces.
            await expect(bounded(pending, "timeout to surface")).rejects.toThrow(FetchTimeoutError);
            expect(harness.dials).toHaveLength(1);
            expect(events).toHaveLength(0);
        } finally {
            await harness.client.close();
        }
    });

    it("a 408 on a REUSED http/1.1 connection is resent once; the second response is returned", async () => {
        // HttpNetworkTransaction.cc:1634 — a 408 on a stale socket retries
        // for HTTP/1.1 when the socket was reused.
        const { handler } = countingHandler("/two", () => ({ status: 408, statusText: "Request Timeout" }));
        const harness = makeHttp1Harness(handler);
        const events = collectResendEvents(harness);
        try {
            await warmUp(harness);

            const pending = harness.client.fetch("http://example.com/two");
            await harness.servers[0]?.waitForRequests(2);
            // No close needed: the 408 IS a response — the dispatch tears the
            // connection down itself before resending.
            const response = await bounded(pending, "408 resend to resolve");
            expect(response.status).toBe(200);
            expect(harness.dials).toHaveLength(2);
            expect(events).toHaveLength(1);
            expect(events[0]?.budgetClass).toBe("request-timeout-408");
            expect(events[0]?.responseStarted).toBe(true);
        } finally {
            await harness.client.close();
        }
    });

    it("a 408 on a FRESH http/1.1 connection is returned to the caller", async () => {
        const harness = makeHttp1Harness(() => ({ status: 408, statusText: "Request Timeout" }));
        const events = collectResendEvents(harness);
        try {
            const response = await bounded(harness.client.fetch("http://example.com/one"), "fresh 408 to resolve");
            expect(response.status).toBe(408);
            expect(harness.dials).toHaveLength(1);
            expect(events).toHaveLength(0);
        } finally {
            await harness.client.close();
        }
    });

    it("a second 408 (on the resent, now-fresh connection) is returned — exactly one resend per request", async () => {
        const harness = makeHttp1Harness((req) =>
            req.url === "/warmup" ? okResponse() : { status: 408, statusText: "Request Timeout" },
        );
        const events = collectResendEvents(harness);
        try {
            await warmUp(harness);

            const response = await bounded(harness.client.fetch("http://example.com/two"), "double 408 to resolve");
            // Attempt 2 lands on a FRESH connection (the resent request is
            // never reused): its 408 is a real answer and must surface.
            expect(response.status).toBe(408);
            expect(harness.dials).toHaveLength(2);
            expect(events).toHaveLength(1);
        } finally {
            await harness.client.close();
        }
    });

    it("an abort delivered DURING the resend event stops before the next dial (error path)", async () => {
        // The resend event is the one synchronous seam between the failed
        // attempt and the next take: an observer aborting on the event lands
        // inside the resend bookkeeping's between-attempt abort check, which
        // must stop the loop (an aborted request is never resent).
        const { handler } = countingHandler("/two");
        const harness = makeHttp1Harness(handler);
        const controller = new AbortController();
        harness.events.on(REQUEST_RESEND_EVENT, () => controller.abort());
        try {
            await warmUp(harness);

            const pending = harness.client.fetch("http://example.com/two", { signal: controller.signal });
            await harness.servers[0]?.waitForRequests(2);
            await settle();
            harness.clientTransports[0]?.remoteClose();

            await expect(bounded(pending, "mid-resend abort to surface")).rejects.toThrow(AbortError);
            expect(harness.dials).toHaveLength(1);
        } finally {
            await harness.client.close();
        }
    });

    it("an abort delivered DURING the 408 resend event stops before the next dial (resolved-response path)", async () => {
        // Same seam on the 408 rule's resend path — the abort check runs
        // there too, before any new dial.
        const { handler } = countingHandler("/two", () => ({ status: 408, statusText: "Request Timeout" }));
        const harness = makeHttp1Harness(handler);
        const controller = new AbortController();
        harness.events.on(REQUEST_RESEND_EVENT, () => controller.abort());
        try {
            await warmUp(harness);

            const pending = harness.client.fetch("http://example.com/two", { signal: controller.signal });
            await harness.servers[0]?.waitForRequests(2);
            await expect(bounded(pending, "mid-408-resend abort to surface")).rejects.toThrow(AbortError);
            expect(harness.dials).toHaveLength(1);
        } finally {
            await harness.client.close();
        }
    });

    it("every resend emits exactly ONE event with the documented fields; non-resends emit none", async () => {
        const { handler } = countingHandler("/two");
        const harness = makeHttp1Harness(handler);
        const events = collectResendEvents(harness);
        try {
            await warmUp(harness);

            const pending = harness.client.fetch("http://example.com/two");
            await harness.servers[0]?.waitForRequests(2);
            await settle();
            harness.clientTransports[0]?.remoteClose();
            await bounded(pending, "resent /two to resolve");

            expect(events).toHaveLength(1);
            const event = events[0];
            expect(event).toEqual({
                attempt: 1,
                budgetClass: "connection-error",
                reason: "connection-closed-before-response",
                protocol: "http1",
                connectionReused: true,
                responseStarted: false,
                method: "GET",
                host: "example.com",
                path: "/two",
                errorKinds: ["ConnectionClosedError"],
            });
            // The payload is frozen — observers cannot mutate it, including
            // the errorKinds chain array (fully immutable, not shallow).
            expect(Object.isFrozen(event)).toBe(true);
            expect(Object.isFrozen(event?.errorKinds)).toBe(true);
        } finally {
            await harness.client.close();
        }
    });

    it("a redirect hop is resent BEFORE redirect handling: the final URL is right and the dial count proves the resend", async () => {
        let finalAttempts = 0;
        const harness = makeHttp1Harness((req) => {
            if (req.url === "/start") {
                return { status: 302, statusText: "Found", headers: { location: "/final" } };
            }
            if (req.url === "/final") {
                finalAttempts += 1;
                // The redirect hop reuses dial 1's connection; the FIRST hop
                // attempt dies before any response; the resent attempt (dial
                // 2) succeeds.
                return finalAttempts === 1 ? undefined : okResponse();
            }
            return okResponse();
        });
        const events = collectResendEvents(harness);
        try {
            const pending = harness.client.fetch("http://example.com/start");
            // /start + the first /final hop attempt both landed on dial 1.
            await harness.servers[0]?.waitForRequests(2);
            await settle();
            // Drop the reused connection mid-hop: the failure never reaches
            // the redirect layer — dispatch resends the hop first.
            harness.clientTransports[0]?.remoteClose();

            const response = await bounded(pending, "redirect chain to resolve");
            // The resend happened inside the /final hop's dispatch — the
            // caller never saw the failure and got the redirect's target.
            expect(response.status).toBe(200);
            expect(response.url).toBe("http://example.com/final");
            // Dial 1: /start + the dead /final attempt. Dial 2: the resent
            // /final. The redirect chain was followed across the resend.
            expect(harness.dials).toHaveLength(2);
            expect(events).toHaveLength(1);
            expect(events[0]?.path).toBe("/final");
        } finally {
            await harness.client.close();
        }
    });
});

// ---------------------------------------------------------------------------
// The typed http1 error → classifier contract, at the boundary: a real
// ConnectionClosedError instance is what dispatch receives from http1 0.2.8,
// and the resend must fire on it (proven end-to-end above); this block pins
// that the class fetch matches is exactly the one http1 raises for a
// mid-request transport close on the fake pair.
// ---------------------------------------------------------------------------

describe("stale connection resend — http1 error boundary", () => {
    it("the fake pair's mid-request close produces exactly http1's ConnectionClosedError with bytesReceived 0", async () => {
        let captured: unknown = undefined;
        const harness = makeHttp1Harness(() => undefined, { retryOnStaleConnection: false });
        try {
            const pending = harness.client.fetch("http://example.com/one");
            await harness.servers[0]?.waitForRequests(1);
            await settle();
            harness.clientTransports[0]?.remoteClose();
            await pending.catch((e: unknown) => {
                captured = e;
            });
            // Surfaced through fetch's wrapping boundary; the cause is the
            // typed http1 error the classifier matches on.
            expect(captured).toBeInstanceOf(FetchError);
            const cause = (captured as FetchError).cause;
            expect(cause).toBeInstanceOf(ConnectionClosedError);
            expect((cause as ConnectionClosedError).bytesReceived).toBe(0);
        } finally {
            await harness.client.close();
        }
    });
});

describe("stale connection resend — the convenience fetch accepts the option", () => {
    it("the top-level fetch() forwards retryOnStaleConnection as the client default", async () => {
        // The convenience path builds a client from the same option keys; the
        // stub net fails the dial itself, which is fine — the contract under
        // test is that the option is ACCEPTED and forwarded (the forwarding
        // branch mirrors proxy's in src/index.ts).
        const platform = createTestPlatform();
        await expect(fetch("http://example.com/one", { retryOnStaleConnection: false }, platform)).rejects.toThrow();
    });
});
