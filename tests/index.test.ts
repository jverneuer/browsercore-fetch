import { afterAll, describe, expect, it } from "vitest";
import { createServer, type IncomingMessage, type Server as HttpServer, type ServerResponse } from "node:http";
import { connect as netConnect, type Socket as NetSocket } from "node:net";
import type { DnsResolver, Net, Platform, Socket } from "@browsercore/contracts";
import { fetch, FetchError, createClient } from "../src/index.js";
import {
    FetchConfigError,
    FetchProxyError,
    FetchTimeoutError,
    ProtocolError,
    RedirectError,
    assertNever,
} from "../src/index.js";
import { createCookieJar } from "@browsercore/cookies";
import { createNodeCryptoProvider } from "./helpers/node-crypto.js";
import { createTestPlatform } from "./helpers/test-platform.js";

// The top-level `fetch()` convenience requires a Platform (its createClient
// throws without an injected EventProvider). fetch never provides its own;
// browsersmith is the composition root that supplies it in production.
const platform = createTestPlatform();

/**
 * The top-level `fetch()` convenience (src/index.ts) builds a one-shot client,
 * dispatches, and closes the client in a finally. It only forwards
 * profile/cookieJar/timeoutMs into the client defaults — it does not expose the
 * transportFactory test seam — so we exercise it through the URL-validation
 * short-circuit, which runs the full function body (build defaults -> create
 * client -> client.fetch -> parseUrl throws -> finally close) without touching
 * the network.
 */

describe("fetch convenience — public re-exports", () => {
    it("re-exports createClient and the error classes", () => {
        expect(typeof createClient).toBe("function");
        expect(typeof fetch).toBe("function");
        expect(FetchError).toBeDefined();
        expect(FetchConfigError).toBeDefined();
        expect(FetchProxyError).toBeDefined();
        expect(FetchTimeoutError).toBeDefined();
        expect(ProtocolError).toBeDefined();
        expect(RedirectError).toBeDefined();
    });

    it("re-exports assertNever", () => {
        expect(typeof assertNever).toBe("function");
        expect(() => assertNever("x" as never)).toThrow();
    });
});

describe("fetch convenience — function body", () => {
    it("rejects an invalid URL with FetchError and runs the finally close", async () => {
        // parseUrl throws before any network access; the one-shot client is
        // still created and closed in the finally. This covers the full body.
        await expect(fetch(":::not-a-url:::", undefined, platform)).rejects.toBeInstanceOf(FetchError);
    });

    it("rejects an unsupported scheme with FetchError", async () => {
        await expect(fetch("ftp://example.com/", undefined, platform)).rejects.toBeInstanceOf(FetchError);
    });

    it("assembles defaults only from present options (no undefined keys)", async () => {
        // Under exactOptionalPropertyTypes the helper must not emit
        // `{ profile: undefined }`. Passing each option exercises every
        // conditional assignment branch. The request still fails at parseUrl.
        const { createCookieJar } = await import("@browsercore/cookies");
        await expect(
            fetch(
                ":::bad:::",
                {
                    profile: "chrome-140" as never,
                    timeoutMs: 10,
                    cookieJar: createCookieJar(),
                },
                platform,
            ),
        ).rejects.toBeInstanceOf(FetchError);
        // Omitting all optional fields exercises the no-assignment path.
        await expect(fetch(":::bad:::", undefined, platform)).rejects.toBeInstanceOf(FetchError);
    });

    it("does not wait for the timeout when parseUrl fails first", async () => {
        const start = Date.now();
        await expect(fetch(":::bad:::", { timeoutMs: 1000 }, platform)).rejects.toBeInstanceOf(FetchError);
        expect(Date.now() - start).toBeLessThan(500);
    });
});

// ---------------------------------------------------------------------------
// One-shot fetch() against a real loopback server: the client is closed in a
// fire-and-forget finally, and close() must not clear the caller's jar (#110).
// ---------------------------------------------------------------------------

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

const loopbackDns: DnsResolver = {
    lookup: async () => [{ address: "127.0.0.1", family: 4 }],
};

/** A Platform whose dial targets the loopback fixture (http needs no crypto). */
function loopbackPlatform(): Platform {
    return {
        ...createTestPlatform(),
        network: { tcp: nodeNet, dns: loopbackDns },
        crypto: { provider: createNodeCryptoProvider() },
    };
}

const loopbackServers: HttpServer[] = [];

afterAll(async () => {
    for (const server of loopbackServers) {
        server.closeAllConnections();
        await new Promise<void>((resolve) => {
            server.close(() => resolve());
        });
    }
});

describe("fetch convenience — close leaves the caller's cookie jar untouched (#110)", () => {
    it("the one-shot fetch() does not clear the jar after its finally close", async () => {
        let markSocketClosed!: () => void;
        const socketClosed = new Promise<void>((resolve) => {
            markSocketClosed = resolve;
        });
        const server: HttpServer = createServer((_req: IncomingMessage, res: ServerResponse) => {
            res.writeHead(200, {
                "content-type": "text/plain",
                "content-length": 2,
                "set-cookie": "sid=abc321; Path=/",
            });
            res.end("ok");
        });
        server.on("connection", (socket: NetSocket) => {
            socket.on("close", () => markSocketClosed());
        });
        loopbackServers.push(server);
        await new Promise<void>((resolve) => {
            server.listen(0, "127.0.0.1", () => resolve());
        });
        const address = server.address();
        if (address === null || typeof address === "string") {
            throw new Error("loopback server did not bind a port");
        }
        const jar = createCookieJar();
        const response = await fetch(
            `http://127.0.0.1:${address.port}/`,
            { cookieJar: jar },
            loopbackPlatform(),
        );
        expect(response.status).toBe(200);
        // Drain closes the pooled socket inside the fire-and-forget finally;
        // once the server sees it close, the old clear has run too.
        await socketClosed;
        await new Promise<void>((resolve) => {
            setTimeout(resolve, 0);
        });
        expect(
            jar
                .getCookies({ hostname: "127.0.0.1", pathname: "/", protocol: "http:" })
                .map((cookie) => cookie.name),
        ).toEqual(["sid"]);
    });
});
