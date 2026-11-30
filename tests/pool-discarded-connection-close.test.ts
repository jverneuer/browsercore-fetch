/**
 * Connection disposal on real TCP + TLS with a SHARED event bus (#103) —
 * real local servers, real sockets, no fake transports.
 *
 * The scenarios put several live connections on ONE injected EventProvider —
 * the production topology (one platform bus carries every connection's
 * transport and TLS channels) — and cut one connection while others are
 * structurally in flight:
 *
 * 1. Cross-delivery: client A completes a request and closes its connection
 *    while client B's request waits for its response on its own connection.
 *    B must receive its response. A cut on A's connection is A's event —
 *    B's connection and its in-flight request must be untouched.
 * 2. Bounded soak: 8 parallel requests x 20 rounds, one client, 8 origins,
 *    zero failures. Each round a completed one-shot connection closes while
 *    all 8 requests are held mid-flight (the incident's emission source: a
 *    connection's TLS close is the event a shared bus delivers to every
 *    other connection), and every server socket is then cut in a gate-chained
 *    cascade — slot k responds only after slot k-1's socket was closed, so
 *    every cut lands strictly between a response and the next request on
 *    that socket. The cut's close event typically reaches the pool only
 *    after the next round's take has already handed the cut socket out
 *    looking open; the failed write then recovers through the teardown +
 *    transparent-resend path on a fresh connection. A server-side cut alone
 *    is not observable by a TLS connection, so the deliberate close is what
 *    makes the round deterministic on a cross-delivering stack: the close is
 *    observed on the shared bus before any gate opens.
 *
 * Both scenarios are deterministic: no client-side timers, no sleeps; the
 * only waits are event-loop drains on observed events and fixed server-side
 * delays comfortably longer than a loopback request.
 */

import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { EventEmitter } from "node:events";
import { request as nodeHttpsRequest, type RequestOptions } from "node:https";
import { createServer as createHttpsServer, type Server as HttpsServer } from "node:https";
import type { IncomingMessage, ServerResponse } from "node:http";
import { connect as netConnect } from "node:net";
import type { DnsResolver, EventProvider, IPAddress, Net, Socket } from "@browsercore/contracts";
import { createClient, type FetchClient } from "../src/index.js";
import { createNodeCryptoProvider } from "./helpers/node-crypto.js";
import { compression } from "./helpers/test-compression.js";

const FIXTURES = fileURLToPath(new URL("./fixtures/certs/ip-literal/", import.meta.url));
const leafKey = readFileSync(`${FIXTURES}leaf-key.pem`);
const leafPem = readFileSync(`${FIXTURES}leaf.pem`);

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

/** Loopback-only stub resolver — IP-literal dials never consult it. */
const loopbackDns: DnsResolver = {
    lookup: async (): Promise<readonly IPAddress[]> => [{ address: "127.0.0.1", family: 4 as const }],
};

/**
 * An EventProvider that records the CHANNEL NAME of every emission before
 * forwarding it to the underlying provider. The tests observe "a connection
 * close reached the bus" through the recorded names — on a scoped stack the
 * channels are namespaced (`<scope>:close`), on an unscoped one the bare
 * event names flow through — so the observation is the same on both.
 */
class RecordingEventProvider implements EventProvider {
    readonly emittedChannelNames: string[] = [];

    constructor(private readonly base: EventProvider) {}

    on(event: string, listener: (...args: unknown[]) => void): void {
        this.base.on(event, listener);
    }

    once(event: string, listener: (...args: unknown[]) => void): void {
        this.base.once(event, listener);
    }

    off(event: string, listener: (...args: unknown[]) => void): void {
        this.base.off(event, listener);
    }

    removeListener(event: string, listener: (...args: unknown[]) => void): void {
        this.base.removeListener(event, listener);
    }

    emit(event: string, ...args: unknown[]): boolean {
        this.emittedChannelNames.push(event);
        return this.base.emit(event, ...args);
    }

    listenerCount(event: string): number {
        return this.base.listenerCount(event);
    }

    removeAllListeners(event?: string): void {
        this.base.removeAllListeners(event);
    }
}

/**
 * Drain the event loop (bounded setImmediate turns — no wall-clock waiting)
 * until an emitted channel name matches. The predicate receives the channel
 * name and its position in the recording. Returns undefined when nothing
 * matched within the bound: the caller fails with the recorded names.
 */
async function waitForEmittedChannel(
    recorder: RecordingEventProvider,
    matches: (channelName: string, index: number) => boolean,
): Promise<string | undefined> {
    const MAX_DRAIN_TURNS = 10_000;
    for (let turn = 0; turn < MAX_DRAIN_TURNS; turn += 1) {
        const index = recorder.emittedChannelNames.findIndex(matches);
        if (index >= 0) {
            return recorder.emittedChannelNames[index];
        }
        await new Promise<void>((resolve) => {
            setImmediate(resolve);
        });
    }
    return undefined;
}

/** A one-shot gate: the producer opens it, consumers await it. */
interface Gate {
    readonly opened: Promise<void>;
    open(): void;
}

function createGate(): Gate {
    let openGate: (() => void) | undefined;
    const opened = new Promise<void>((resolve) => {
        openGate = resolve;
    });
    return {
        opened,
        // The executor above ran synchronously, so openGate is set.
        open(): void {
            openGate?.();
        },
    };
}

/** GET one URL with node's own HTTPS agent — a control path outside the stack under test. */
function nodeHttpsGetStatusCode(url: string): Promise<number> {
    const options: RequestOptions = { rejectUnauthorized: false };
    return new Promise((resolve, reject) => {
        nodeHttpsRequest(url, options, (res: IncomingMessage) => {
            res.resume();
            resolve(res.statusCode ?? 0);
        })
            .on("error", reject)
            .end();
    });
}

/** Listen an HTTPS HTTP/1.1 server (fixture leaf, ALPN pinned) on a loopback port. */
async function listenHttpsH1(
    handler: (req: IncomingMessage, res: ServerResponse) => void,
): Promise<{ server: HttpsServer; port: number }> {
    return new Promise((resolve) => {
        const server = createHttpsServer({ key: leafKey, cert: leafPem, ALPNProtocols: ["http/1.1"] });
        server.on("request", handler);
        server.listen(0, "127.0.0.1", () => {
            const port = (server.address() as { port: number }).port;
            resolve({ server, port });
        });
    });
}

/** Close a server: destroy leftover sockets first so the close callback always fires. */
async function closeHttpsServer(server: HttpsServer): Promise<void> {
    server.closeAllConnections();
    await new Promise<void>((resolve) => {
        server.close(() => resolve());
    });
}

/** One client-wide platform: a fresh recorder bus shared by every client created from it. */
interface SharedBusPlatform {
    readonly events: EventProvider;
    readonly recorder: RecordingEventProvider;
}

function createSharedBusPlatform(): SharedBusPlatform {
    const recorder = new RecordingEventProvider(new EventEmitter());
    return { events: recorder, recorder };
}

function createClientOn(platform: SharedBusPlatform): FetchClient {
    // These rows exercise connection disposal, not certificate verification:
    // the fixture leaf is presented by real servers but never anchored.
    return createClient({
        net: nodeNet,
        dns: loopbackDns,
        events: platform.events,
        crypto: createNodeCryptoProvider(),
        compression,
        tls: { certificateVerification: "none" },
    });
}

describe("connection disposal on a shared event bus (#103)", () => {
    it("a client closing its completed connection does not kill another client's in-flight request", async () => {
        // B's response is withheld until /release arrives; A completes a
        // request and closes its whole client (its pooled connection with it)
        // while B waits. When A's close has reached the shared bus — the
        // deliverance is synchronous at that point on every stack shape — the
        // test releases B, and B's request must complete on ITS OWN
        // connection. An unscoped bus delivers A's close to B's connection
        // too, killing the in-flight request; that failure is the regression.
        const holdStarted = createGate();
        const releaseGate = createGate();
        const { server, port } = await listenHttpsH1((req, res) => {
            if (req.url === "/hold") {
                holdStarted.open();
                void releaseGate.opened.then(() => {
                    res.writeHead(200, { "content-type": "text/plain", "content-length": 4 });
                    res.end("held");
                });
                return;
            }
            if (req.url === "/release") {
                releaseGate.open();
                res.writeHead(200, { "content-type": "text/plain", "content-length": 8 });
                res.end("released");
                return;
            }
            res.writeHead(200, { "content-type": "text/plain", "content-length": 2 });
            res.end("ok");
        });
        try {
            const platform = createSharedBusPlatform();
            const clientA = createClientOn(platform);
            const clientB = createClientOn(platform);
            // B first: its connection dials, its request is sent, its response
            // is withheld server-side. The outcome wrapper captures a failure
            // immediately (no unhandled rejection window) while the test
            // drives A.
            const bOutcome = clientB
                .fetch(`https://127.0.0.1:${port}/hold`)
                .then(
                    (response) => ({ ok: true as const, response }),
                    (error: Error) => ({ ok: false as const, error }),
                );
            await holdStarted.opened;

            // A: a full request on its own connection, then close — the pool
            // drain closes A's connection, and its close event lands on the
            // shared bus.
            const aResponse = await clientA.fetch(`https://127.0.0.1:${port}/`);
            expect(aResponse.status).toBe(200);
            await clientA.close();
            const closeChannel = await waitForEmittedChannel(platform.recorder, (channelName) =>
                channelName.includes("close"),
            );
            expect(
                closeChannel,
                `A's connection close never reached the shared bus; recorded: ${platform.recorder.emittedChannelNames.join(", ")}`,
            ).toBeDefined();

            // Release B's withheld response through node's own agent.
            expect(await nodeHttpsGetStatusCode(`https://127.0.0.1:${port}/release`)).toBe(200);
            const outcome = await bOutcome;
            if (!outcome.ok) {
                throw new Error(
                    `B's in-flight request died while its own connection stayed open: ${outcome.error.message}`,
                    { cause: outcome.error },
                );
            }
            expect(outcome.response.status).toBe(200);
            expect(new TextDecoder().decode(await outcome.response.body())).toBe("held");
            await clientB.close();
        } finally {
            await closeHttpsServer(server);
        }
    });

    it("a bounded soak: 8 parallel requests x 20 rounds against connection-cutting servers, zero failures", { timeout: 120_000 }, async () => {
        const SLOTS = 8;
        const ROUNDS = 20;
        // Server-side hold after the previous slot's cut — comfortably longer
        // than a loopback response delivery, so the earlier cut is always
        // already observable while later slots are still waiting.
        const CUT_LAG_MS = 60;

        // One server per slot = one origin = one pool entry per slot; a
        // round's 8 requests are 8 real parallel connections on ONE client
        // (one shared bus — the published failure's topology). The reaper
        // rides slot 0's server on its own one-shot client: its completed
        // request's connection closes while all 8 slots are held mid-flight.
        let roundGates: readonly Gate[] | undefined;
        const makeSlotHandler =
            (slot: number) =>
            (req: IncomingMessage, res: ServerResponse): void => {
                const gates = roundGates;
                if (gates === undefined) {
                    res.destroy();
                    return;
                }
                const body = Buffer.from(req.url ?? "/");
                if (req.url === "/reap") {
                    // The reaper's request answers immediately and keeps the
                    // connection; the reaper client closes it client-side.
                    res.writeHead(200, { "content-type": "text/plain", "content-length": body.length });
                    res.end(body);
                    return;
                }
                const gate = gates[slot];
                if (gate === undefined) {
                    res.destroy();
                    return;
                }
                void gate.opened.then(() => {
                    setTimeout(() => {
                        res.writeHead(200, { "content-type": "text/plain", "content-length": body.length });
                        // Cut strictly between the response and any next
                        // request on this socket: end the TLS connection in
                        // the flush callback, then — and only then — start the
                        // next slot's hold. Slot k is therefore still waiting
                        // for its gate whenever slot k-1 is cut: a cut always
                        // lands while other requests of the round are in
                        // flight, with no timing assumption on the client.
                        res.end(body, () => {
                            res.socket?.end();
                            gates[slot + 1]?.open();
                        });
                    }, CUT_LAG_MS);
                });
            };
        const slots = Array.from({ length: SLOTS }, (_unused, slot) => slot);
        const servers = await Promise.all(slots.map(async (slot) => await listenHttpsH1(makeSlotHandler(slot))));
        try {
            const platform = createSharedBusPlatform();
            const client = createClientOn(platform);
            const reaper = createClientOn(platform);
            const ports = servers.map((entry) => entry.port);
            const failures: string[] = [];
            for (let round = 0; round < ROUNDS; round += 1) {
                // Fresh gate chain per round: slot 0 waits for the reaper's
                // close to reach the bus, slot k waits for slot k-1's cut.
                const gates = Array.from({ length: SLOTS }, () => createGate());
                roundGates = gates;
                // Start the 8 requests; their responses are withheld
                // server-side until the gates open below.
                const slotAttempts = slots.map(async (slot) => {
                    const path = `/r${round}s${slot}`;
                    try {
                        const response = await client.fetch(`https://127.0.0.1:${ports[slot]}${path}`);
                        const bodyText = new TextDecoder().decode(await response.body());
                        if (response.status !== 200 || bodyText !== path) {
                            failures.push(
                                `round ${round} slot ${slot}: status ${response.status}, body ${JSON.stringify(bodyText)}` +
                                    ` (wanted 200, ${JSON.stringify(path)})`,
                            );
                        }
                    } catch (error) {
                        failures.push(`round ${round} slot ${slot}: ${error instanceof Error ? error.message : String(error)}`);
                    }
                });
                // All 8 requests are in flight and held server-side. Close the
                // reaper's completed connection, observe the close on the
                // shared bus (the delivery fan-out is synchronous at that
                // point on every stack shape), and only then let the round
                // proceed.
                const reapResponse = await reaper.fetch(`https://127.0.0.1:${ports[0]}/reap`);
                expect(reapResponse.status).toBe(200);
                const channelsBeforeClose = platform.recorder.emittedChannelNames.length;
                await reaper.close();
                const closeChannel = await waitForEmittedChannel(
                    platform.recorder,
                    (channelName, index) => index >= channelsBeforeClose && channelName.includes("close"),
                );
                expect(
                    closeChannel,
                    `the reaper's close never reached the shared bus in round ${round}; recorded: ` +
                        `${platform.recorder.emittedChannelNames.slice(channelsBeforeClose).join(", ")}`,
                ).toBeDefined();
                gates[0]?.open();
                await Promise.all(slotAttempts);
            }
            expect(
                failures,
                `${failures.length} of ${ROUNDS * SLOTS} requests failed; first failures:\n${failures.slice(0, 5).join("\n")}`,
            ).toEqual([]);
            await client.close();
        } finally {
            await Promise.all(servers.map(async (entry) => await closeHttpsServer(entry.server)));
        }
    });
});
