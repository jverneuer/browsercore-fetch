/**
 * Connection pooling for @browsercore/fetch.
 *
 * A pool maps each origin (host:port) — plus the proxy identity when a
 * connection is tunneled — to at most one pooled protocol connection
 * (HTTP/1.1 or HTTP/2). Connections are established lazily on first use and
 * reused for subsequent requests to the same key. An HTTP/1.1 entry is
 * EXCLUSIVE while a request is in flight (the protocol is serial); a
 * concurrent take dials another connection, which the store path leaves
 * unpooled rather than overwriting the incumbent. HTTP/2 sessions multiplex
 * and stay shareable. Each entry carries an idle eviction timer: a
 * connection unused for `idleTimeoutMs` is closed and dropped.
 *
 * The pool key includes the proxy (scheme/host/port + an opaque credentials
 * digest, see `poolKey`): two requests to the same origin through different
 * proxies — or with different credentials on the same proxy — never share a
 * connection, and a tunneled connection is never reused for another
 * origin/proxy pair.
 *
 * Every connection carries its own underlying transport (`rawTransport` on
 * the {@link PooledConnection}), and `release`/`teardown` operate on the
 * BORROWED connection rather than on the key: a request that fails therefore
 * force-closes exactly the socket it was using, and a connection established
 * while the key was already occupied never overwrites that entry — it is
 * handed to its caller as a one-shot (never pooled) and retired when the
 * caller returns it. This is what keeps concurrent establishments for the
 * same key free of orphaned or wrongly evicted connections. (The connection's
 * graceful `close()` blocks on in-flight requests, which would deadlock
 * against a peer that never replies — hence the raw force-close.)
 *
 * Server-initiated closes are evicted immediately: the pool subscribes to the
 * tracked transport's `close` event, and a close while the entry is still
 * pooled (the server or its LB dropped an idle connection) removes that entry,
 * so the next request dials fresh instead of failing on a dead connection.
 * A take whose transport is already dead (close event not yet processed)
 * discards the entry and redials transparently within the same take.
 *
 * For `https:` entries the liveness surface is the EFFECTIVE transport — the
 * TLS adapter carried on the pooled connection, not the raw TCP dial: the TLS
 * stream can terminate (silent read failure, close_notify) WITHOUT any
 * TCP-level close on the raw socket, so an entry whose TLS side is dead must
 * never be handed out (browsers check socket liveness at handout) and its
 * adapter's `close` event evicts it like a raw close does. Plain-`http:` and
 * test-seam entries carry the raw transport as their effective transport, so
 * both checks collapse into one surface there.
 */

import type { PrefacePingOptions } from "@browsercore/http2";
import type { Transport } from "@browsercore/transport";
import type {
    Clock,
    CompressionProvider,
    CryptoProvider,
    DnsResolver,
    EventProvider,
    Net,
    ProfileId,
    ProxyConfig,
    Socket,
} from "@browsercore/contracts";
import type { BrowserProfile } from "@browsercore/profiles";
import { assertNever } from "./utils.js";
import { FetchError, wrapProxyError } from "./errors.js";
import {
    establishConnection,
    establishHttp1OverTransport,
    openPlainTcpTransport,
    openProxiedTransport,
    openTcpTransport,
    type PooledConnection,
} from "./dispatch.js";
import { poolKey, type PoolKey } from "./url.js";
import { systemClock, type ParsedUrl, type TimerHandle, type TlsPolicy } from "./types.js";

/** Default pooled-connection idle eviction timeout in milliseconds. */
const DEFAULT_IDLE_TIMEOUT_MS = 30_000;

/** Options for {@link createPool}. Fields are optional and mutable. */
export interface PoolOptions {
    /**
     * Platform event provider. Injected by the application entrypoint
     * (e.g. browsersmith passes its EventProvider). Required — fetch never
     * provides its own; the composition root is the sole source. No fallback.
     */
    events: EventProvider;
    /**
     * Idle pool eviction timeout in ms. A pooled connection that goes unused
     * for this duration is closed and evicted. Pass 0 to disable idle eviction.
     * Default 30_000.
     */
    idleTimeoutMs?: number;
    /**
     * Platform-provided TCP implementation. Injected by the application
     * entrypoint (e.g. browsersmith passes the Node adapter).
     */
    net?: Net;
    /**
     * Platform-provided DNS resolver. Injected by the application entrypoint
     * (e.g. browsersmith passes the Node adapter).
     */
    dns?: DnsResolver;
    /**
     * Platform compression provider. Injected by the application entrypoint.
     * Serves both dial paths: on the real-TLS path it carries RFC 8879
     * certificate compression (when present the ClientHello advertises
     * compress_certificate and CompressedCertificate replies are expanded,
     * when absent the tls layer strips the extension), and it is http1's
     * response-body decompression backend on every path — including the
     * `transportFactory` seam, which has no TLS to compress but still needs
     * gzip/deflate/br responses decoded.
     */
    compression?: CompressionProvider;
    /**
     * Platform crypto provider. Injected by the application entrypoint
     * (e.g. browsersmith passes `platform.crypto.provider`). Required for the
     * real-TCP path (TLS handshake + HTTP/2); the test seam (`transportFactory`)
     * bypasses it.
     */
    crypto?: CryptoProvider;
    /**
     * Time + timer source — the canonical `Clock` from
     * `@browsercore/contracts` (0.2.7). The pool's idle-eviction timers arm
     * on it, never on a bare `setTimeout` (audit #6). The client resolves the
     * Clock once (`options.clock ?? platform.time ?? systemClock`) and
     * threads it here; direct `createPool` callers get {@link systemClock}.
     * Inject a manual-advance Clock for deterministic idle-eviction tests.
     */
    clock?: Clock;
    /**
     * Client-level trust anchors (raw DER-encoded root certificates). The
     * client validates + freezes them once, at `createClient`, and threads the
     * same frozen copy here; every https dial — DIRECT and PROXIED (TLS always
     * terminates at the origin, never at the proxy) — hands them to
     * `establishConnection`, which passes them on to `connectTls`. They are
     * one source in the resolution order; when absent, `tls` carries whatever
     * source won. Pool entries are per client, so the anchors naturally live
     * exactly as long as the connections they verify.
     */
    trustAnchors?: readonly Uint8Array[];
    /**
     * The client-resolved certificate-verification policy
     * (`FetchClientOptions.tls` — a {@link TlsPolicy}): the
     * @browsercore/tls option surface that package documents as caller policy,
     * validated + resolved ONCE at `createClient` (surface keys checked, an
     * absent mode defaulted to `"chrome"`, anchors copied + frozen, runtime
     * root store resolved when a verifying mode needs it) and threaded onto
     * every https dial — DIRECT and PROXIED — the same way `trustAnchors`
     * above is. The client always sets it: the resolution turns an absent mode
     * into an explicit `"chrome"`.
     */
    tls?: TlsPolicy;
    /**
     * Opt-in preface-PING connection check for HTTP/2 connections, threaded
     * verbatim to `connectHttp2` (Chromium's MaybeSendPrefacePing: before a
     * request's HEADERS or non-empty DATA, a PING is written when no frame
     * has been read for `idleMs`, and `hungMs` of read silence after it tears
     * the connection down). Absent → the key is omitted from the Http2Options
     * and the check stays OFF. Client-level: connections are pooled per
     * client, so the value lives exactly as long as the connections it
     * configures.
     */
    prefacePing?: PrefacePingOptions;
    /**
     * Test seam: override how the transport for an origin is established.
     * When provided, this is called instead of opening a real TCP transport +
     * TLS handshake. It must return a {@link Transport} that speaks the bytes
     * the HTTP layer expects on the *server* side of the connection.
     *
     * The factory replaces everything below the HTTP layer — TCP dial, TLS,
     * and (when a proxy is configured) the proxy tunnel. It therefore receives
     * the endpoint that is actually dialed: the PROXY's host/port when the
     * request is proxied, the origin's otherwise.
     */
    transportFactory?: (host: string, port: number) => Promise<Transport> | Transport;
}

/**
 * The connection pool surface the client orchestrates against. Every borrow
 * (a {@link PooledConnection} from {@link ConnectionPool.getConnection}) must
 * come back through exactly one of `release` or `teardown`, WITH the
 * connection object — the pool acts on that connection's identity, never on
 * the pool key alone, so a request can never close or evict a different
 * connection that now occupies its key.
 */
export interface ConnectionPool {
    /**
     * Get or establish a connection for the given URL + profile. When
     * `proxy` is set the connection is tunneled through it and pooled under
     * the origin+proxy key. When the key is already occupied by a live
     * connection established concurrently, the fresh dial is returned to the
     * caller WITHOUT being pooled (a one-shot: `release`/`teardown` retire
     * it) so the occupied entry is never overwritten.
     *
     * `signal` aborts THIS dial (#111): an establishment still in flight when
     * the request times out or aborts is destroyed rather than left running
     * unattended (`pooledRef` exists only after the take resolves, so the
     * timeout path otherwise had nothing to tear down). The abort destroys the
     * dial's raw socket as soon as one exists; if the handshake completed
     * first, the fresh connection is retired instead of stored.
     */
    getConnection(url: ParsedUrl, profileId: ProfileId | undefined, proxy?: ProxyConfig, signal?: AbortSignal): Promise<PooledConnection>;
    /**
     * Return a borrowed connection to the pool. When the connection is still
     * the pooled entry for its key, its idle timer restarts; when it is not
     * (a one-shot from a lost establish race, or an entry that died or was
     * replaced while borrowed) the connection is closed — it has no pool
     * entry to return to.
     */
    release(url: ParsedUrl, proxy: ProxyConfig | undefined, pooled: PooledConnection): void;
    /**
     * Force-close the borrowed connection's own raw transport and evict its
     * pool entry — but only that connection's: a newer connection pooled
     * under the same key stays untouched.
     */
    teardown(url: ParsedUrl, proxy: ProxyConfig | undefined, pooled: PooledConnection): void;
    /** Close and evict every pooled connection. */
    drain(): Promise<void>;
}

/**
 * Whether a tracked transport is still usable. A pooled entry's transport is
 * `"open"` while healthy; `"closed"` (remote close, error, timeout) or
 * `"closing"` means the entry is dead and must not be handed out.
 */
function isTransportOpen(transport: Transport | undefined): boolean {
    return transport !== undefined && transport.state.state === "open";
}

/** Close a single pooled connection (protocol-aware), ignoring errors. */
async function closePooled(pooled: PooledConnection): Promise<void> {
    switch (pooled.protocol) {
        case "http1":
            await pooled.conn.close({ kind: "client_close" });
            break;
        case "http2":
            await pooled.conn.close();
            break;
        default:
            assertNever(pooled);
    }
}

/**
 * Retire a connection that has no pool entry to return to: a one-shot from a
 * lost establish race, an entry that was discarded, evicted or torn down
 * while borrowed ({@link discardDeadEntry}), or an entry that died or was
 * replaced while borrowed. Graceful close — the request is over, so nothing
 * needs force-unblocking, and the connection may still be healthy. Fire and
 * forget, errors ignored: a close failure cannot resurrect the retired
 * connection, and no caller here awaits a result.
 */
function retireUnpooled(pooled: PooledConnection): void {
    void closePooled(pooled).catch(() => {});
}

/**
 * Run protocol establishment over an ALREADY-OPEN transport. When establishment
 * fails, close the transport before propagating: a rejected handshake must not
 * leave the peer holding a half-open socket. The request settles with the
 * establishment error either way — the close only releases the dial, so it is
 * fire-and-forget and its errors are ignored.
 */
async function establishOverTransport<T>(transport: Transport, establish: () => Promise<T>): Promise<T> {
    try {
        return await establish();
    } catch (err) {
        void transport.close().catch(() => {});
        throw err;
    }
}

/**
 * One in-flight establishment (#111).
 *
 * A dial that has not resolved yet is in NO pool map — an entry is stored only
 * after the handshake completes — so without this tracking a request that
 * times out (or aborts, or a client that closes) while its dial is pending has
 * nothing to tear down: the socket stays open for the life of the process.
 * `abort()` destroys the dial's raw socket as soon as one exists (a graceful
 * transport close is the fallback when only a test-seam transport does),
 * which unblocks the pending handshake; if the handshake completed first, the
 * caller retires the fresh connection instead of storing it.
 */
interface PendingDial {
    abort(): void;
}

/**
 * Wrap the injected Net so every dial records the raw {@link Socket} it opens
 * (#111).
 *
 * The contract's `close()` is a GRACEFUL half-close (`socket.end()`), which a
 * silent or blackholed TLS peer never answers — the client socket would stay
 * half-open for the life of the process. A pending dial therefore needs the
 * raw socket handle to destroy it; this wrapper hands it to the dial's owner
 * as soon as the transport layer opens it, without any protocol code reaching
 * past the injected adapter.
 */
function captureSockets(
    net: Net | undefined,
    onSocket: ((socket: Socket) => void) | undefined,
): Net | undefined {
    if (net === undefined || onSocket === undefined) {
        return net;
    }
    return {
        connect(connectOptions) {
            const socket = net.connect(connectOptions);
            onSocket(socket);
            return socket;
        },
    };
}

/**
 * Create a {@link ConnectionPool}. `lookupProfile` is injected so the pool stays
 * decoupled from the profiles package's import path.
 */
export function createPool(
    options: PoolOptions,
    lookupProfile: (id: ProfileId) => BrowserProfile | undefined,
    fallbackProfile: BrowserProfile,
): ConnectionPool {
    const pool = new Map<PoolKey, PooledConnection>();
    // Establishments that have not resolved yet (TCP/TLS/proxy handshakes in
    // flight). They are reachable nowhere else until stored, so a timeout,
    // abort or drain must find them here (#111).
    const pendingDials = new Set<PendingDial>();
    // Idle-eviction timer handles, keyed by pool key. Opaque Clock tokens —
    // never NodeJS.Timeout (audit #6: the pool's timers arm on the injected
    // canonical Clock, so the handle type is whatever that Clock hands back).
    const idleTimers = new Map<PoolKey, TimerHandle>();
    const idleTimeoutMs = options.idleTimeoutMs ?? DEFAULT_IDLE_TIMEOUT_MS;
    // The client resolves the Clock once and threads it in; direct createPool
    // callers fall back to the systemClock default (audit #6).
    const clock: Clock = options.clock ?? systemClock;

    /** Clear (without resetting) the idle TTL for a pooled connection. */
    function clearIdleTimer(key: PoolKey): void {
        const existing = idleTimers.get(key);
        if (existing !== undefined) {
            clock.clearTimeout(existing);
            idleTimers.delete(key);
        }
    }

    /**
     * Start (or reset) the idle TTL for a pooled connection. When the timer
     * fires the connection has been unused for `idleTimeoutMs`, so we evict it.
     * Armed on the injected Clock — never a bare `setTimeout` (audit #6) — so
     * a manual-advance test Clock evicts at an exact virtual instant.
     */
    function startIdleTimer(key: PoolKey): void {
        if (idleTimeoutMs <= 0) {
            // Idle eviction disabled.
            return;
        }
        clearIdleTimer(key);
        idleTimers.set(
            key,
            clock.setTimeout(idleTimeoutMs, () => {
                void evict(key);
            }),
        );
    }

    /** Evict one pooled connection: clear its timer, close it, drop it. */
    async function evict(key: PoolKey): Promise<void> {
        clearIdleTimer(key);
        const pooled = pool.get(key);
        pool.delete(key);
        if (pooled !== undefined) {
            await closePooled(pooled);
        }
    }

    /**
     * Tear a BORROWED connection down outside the normal request lifecycle —
     * used by the timeout and abort paths. We force-close the borrowed
     * connection's OWN raw transport rather than its graceful close(): an
     * HTTP/1.1 close() blocks until in-flight requests drain, but a request
     * whose peer never replies will never drain while the transport stays
     * open. Closing the raw dial (not the TLS adapter above it) keeps the
     * force abrupt — a TLS close_notify queues behind pending writes, which
     * is exactly what a hung peer can stall. The close unblocks the request
     * (its read rejects), letting teardown complete.
     *
     * Identity, not key: the pool entry is evicted only when it is still the
     * borrowed connection. A connection a concurrent establish pooled under
     * this key in the meantime is a different socket and stays untouched.
     */
    function teardownBorrowed(key: PoolKey, pooled: PooledConnection): void {
        pooled.inFlight = false;
        void pooled.rawTransport.close();
        if (pool.get(key) === pooled) {
            clearIdleTimer(key);
            pool.delete(key);
        }
    }

    /**
     * Drop a dead pool entry: clear its idle timer, remove the entry, and close
     * the discarded protocol connection — guarded by identity so a late trigger
     * can never remove (or close) a NEWER entry re-established under the same
     * key. Two triggers: the transport `close` watcher (server-initiated close
     * while pooled) and the take path (entry found dead at getConnection time).
     * The guard covers the close too: the entry and its idle deadline belong to
     * the DISCARDED connection, so a stale trigger from a replaced connection is
     * a no-op — the replacement already retired the old connection when it
     * discarded it.
     *
     * The discarded connection is closed immediately (graceful, fire-and-forget):
     * dropping the entry alone only makes it unreachable from the pool, while the
     * event bus and any in-flight forwarders still pin it, so cleanup would
     * depend on the TLS layer noticing the transport death. Nothing here awaits
     * the close and its errors are ignored ({@link retireUnpooled}): the discard
     * has no caller awaiting a result, and a graceful close() blocks on in-flight
     * requests — which a dead transport settles on its own — so the pool must
     * never block on it.
     */
    function discardDeadEntry(key: PoolKey, pooled: PooledConnection): void {
        if (pool.get(key) === pooled) {
            clearIdleTimer(key);
            pool.delete(key);
            retireUnpooled(pooled);
        }
    }

    /**
     * Evict an entry whose transport closed. This is the server-initiated
     * close path (LB idle timeout, h2 GOAWAY followed by FIN, RST): the close
     * fires while the entry is still pooled and no request of ours is in
     * flight to notice, so without this watcher the dead entry survives until
     * the next request takes it and fails. Client-initiated closes (idle
     * eviction, teardown, drain) delete the entry BEFORE their close event
     * fires — the identity guard in {@link discardDeadEntry} turns those
     * events into no-ops, leaving their semantics unchanged.
     */
    function watchTransportClose(key: PoolKey, transport: Transport, pooled: PooledConnection): void {
        transport.on("close", () => {
            discardDeadEntry(key, pooled);
        });
    }

    /**
     * Store a freshly established connection under its key — unless a
     * concurrent establish for the same key completed while this dial was in
     * flight and its entry is still live. In that race the first completer
     * stores and the second completer loses; the check and the store run
     * synchronously (no await between them), so the order is deterministic.
     *
     * The loser's connection is handed to its caller anyway (the caller is
     * about to dispatch and needs A connection) but is deliberately NOT
     * pooled and NOT closed here: overwriting the live entry would orphan it,
     * closing it would waste a healthy socket, and pooling a second entry is
     * impossible (one entry per key). Instead it travels as a one-shot — the
     * caller's `release`/`teardown` retire it (identity mismatch → close), so
     * it can never leak. The same race path serves a take that arrives while
     * the incumbent HTTP/1.1 connection already has a request in flight: the
     * take dials fresh, `storeEstablished` sees the live incumbent and leaves
     * the fresh connection unpooled, so the concurrent request gets its own
     * socket instead of interleaving bytes on the borrowed one.
     */
    function storeEstablished(key: PoolKey, pooled: PooledConnection, rawTransport: Transport): void {
        const incumbent = pool.get(key);
        if (incumbent !== undefined) {
            if (isTransportOpen(incumbent.rawTransport) && isTransportOpen(incumbent.transport)) {
                // Live newer entry occupies the key: leave it and leave ours
                // unpooled. The watchers and idle timer below are for stored
                // entries only — a one-shot needs none (there is nothing to
                // evict and no idle period to bound).
                return;
            }
            discardDeadEntry(key, incumbent);
        }
        pool.set(key, pooled);
        // The tracked transport is the bottom of this entry's stack (raw TCP,
        // tunneled proxy stream, or the test-seam factory transport) — the
        // layer that observes the server closing the socket.
        watchTransportClose(key, rawTransport, pooled);
        // The EFFECTIVE transport (TLS adapter for https:, the raw dial
        // itself otherwise) watches too: a TLS stream can die with no
        // TCP-level close on the raw socket, and its close event must evict
        // the idle entry exactly like a raw close does. Same object on the
        // plain paths — skip the duplicate registration.
        if (pooled.transport !== rawTransport) {
            watchTransportClose(key, pooled.transport, pooled);
        }
        startIdleTimer(key);
    }

    /**
     * Establish a new connection for the given key, returning it. The
     * transport is opened exactly once and reused for both the protocol
     * handshake and the pooled entry's raw-transport surface (so teardown can
     * force-close the same socket).
     *
     * Establishment paths:
     * - `transportFactory` set (test seam) — the factory replaces everything
     *   below the HTTP layer, so it receives the dialed endpoint (the proxy's
     *   when proxied) and its transport goes straight to HTTP/1.1.
     * - direct real path — TCP to the origin, then the scheme branch:
     *   `https:` TLS + ALPN dispatch; `http:` plaintext HTTP/1.1 directly
     *   over the TCP transport (#78).
     * - proxied real path — `openProxiedTransport` dials the proxy and
     *   tunnels; the same scheme branch then runs over the tunneled stream
     *   (TLS end-to-end with the origin for `https:`, plaintext HTTP/1.1
     *   inside the tunnel for `http:`).
     */
    async function establishAndStore(
        url: ParsedUrl,
        profile: BrowserProfile,
        proxy: ProxyConfig | undefined,
        /**
         * Notified with the raw transport the moment it exists, so an in-flight
         * dial's owner can destroy it while the handshake is still pending
         * (#111). Optional: direct callers that never cancel skip the call.
         */
        onTransport?: (transport: Transport) => void,
        /**
         * Notified with each raw socket the dial opens, so an in-flight dial's
         * owner can DESTROY it (#111): `close()` alone is a graceful half-close
         * a silent peer never answers. Optional like `onTransport`.
         */
        onSocket?: (socket: Socket) => void,
    ): Promise<PooledConnection> {
        const key = poolKey(url, proxy);
        const dialNet = captureSockets(options.net, onSocket);
        let transport: Transport;
        let pooled: PooledConnection;
        if (options.transportFactory !== undefined) {
            // Test seam: a caller-supplied factory yields a transport that
            // already speaks the HTTP layer's bytes (past any TLS — and any
            // proxy tunnel — the production path would have applied). Fake
            // servers in tests speak HTTP/1.1. The compression provider is
            // threaded with the same options/platform resolution the real
            // path's establishConnection consumes, so compressed responses
            // decode identically over both dial paths.
            const dialed = proxy === undefined ? { host: url.host, port: url.port } : { host: proxy.host, port: proxy.port };
            try {
                transport = await options.transportFactory(dialed.host, dialed.port);
            } catch (err) {
                // The seam stands in for the proxy dial, so proxy-shaped
                // failures raised here get the same typed wrapping as the
                // real path would apply; anything else propagates unchanged.
                throw wrapProxyError(err);
            }
            onTransport?.(transport);
            pooled = await establishOverTransport(transport, () => establishHttp1OverTransport(transport, options.compression));
        } else if (proxy === undefined) {
            // establishConnection applies the profile's HTTP/2 settings to the
            // connection when ALPN negotiates h2 — no separate step needed here.
            // net/dns/events/crypto come from Platform, threaded through
            // client → pool. openTcpTransport throws a clear error when net/dns
            // are missing, so let it run first to preserve that error path.
            transport = url.scheme === "http"
                ? // Plain HTTP (#78) dials on a PRIVATE event bus — see
                  // openPlainTcpTransport. net/dns validation error paths are
                  // identical to the shared-bus dial below.
                  await openPlainTcpTransport(url, dialNet, options.dns)
                : await openTcpTransport(url, dialNet, options.dns, options.events);
            onTransport?.(transport);
            if (url.scheme === "http") {
                // Plain HTTP (#78): the dialed bytes ARE the application
                // stream — hand the transport directly to the HTTP/1.1 layer.
                // No TLS adapter and no ALPN: h2 is TLS-only in practice, so
                // a plaintext target has exactly one protocol to speak. Plain
                // HTTP needs no crypto provider.
                pooled = await establishOverTransport(transport, () => establishHttp1OverTransport(transport, options.compression));
            } else {
                // crypto is required for the https path (TLS handshake +
                // HTTP/2): throw a clear error if it is missing rather than
                // failing later in the handshake with a confusing message.
                const crypto = options.crypto;
                if (crypto === undefined) {
                    throw new FetchError(
                        "createPool requires a crypto provider for the real-TCP path. " +
                            "Pass crypto via PoolOptions or provide a Platform.",
                    );
                }
                // Client-level trustAnchors and prefacePing (opt-in h2
                // preface PING) thread on BOTH https dial paths —
                // direct and proxied — so a proxied connection verifies the
                // origin's chain exactly like a direct one (TLS ends at the
                // origin) and pings like a direct one too.
                pooled = await establishOverTransport(transport, () =>
                    establishConnection(transport, profile, url.host, options.events, crypto, options.compression, options.trustAnchors, options.prefacePing, options.tls));
            }
        } else {
            // openProxiedTransport throws a clear error when the net adapter
            // is missing and wraps proxy-handshake failures, so let it run
            // before the crypto guard to preserve those error paths.
            transport = await openProxiedTransport(url, proxy, dialNet, options.dns);
            onTransport?.(transport);
            if (url.scheme === "http") {
                // Tunneled plain HTTP (#78): the CONNECT/SOCKS tunnel is
                // established first (proxy identity keys the pool entry as
                // for https), then HTTP/1.1 runs in plaintext over the
                // tunneled stream — TLS never applies to an http: origin.
                pooled = await establishOverTransport(transport, () => establishHttp1OverTransport(transport, options.compression));
            } else {
                const crypto = options.crypto;
                if (crypto === undefined) {
                    throw new FetchError(
                        "createPool requires a crypto provider for the proxied path. " +
                            "Pass crypto via PoolOptions or provide a Platform.",
                    );
                }
                // TLS terminates at the ORIGIN, not the proxy — serverName stays
                // the origin host and the handshake runs over the tunneled stream.
                // Client-level anchors + prefacePing thread here too (see the
                // direct path above).
                pooled = await establishOverTransport(transport, () =>
                    establishConnection(transport, profile, url.host, options.events, crypto, options.compression, options.trustAnchors, options.prefacePing, options.tls));
            }
        }
        storeEstablished(key, pooled, transport);
        return pooled;
    }

    /**
     * Establish a connection while tracking its dial until it resolves (#111).
     *
     * The pending-dial set is the only reference to an establishment that has
     * not stored an entry yet. `signal` aborts THIS dial when its request times
     * out or aborts; `drain()` aborts whatever is still pending. Aborting
     * destroys the captured raw socket as soon as one exists, which unblocks
     * the handshake; if the handshake completed first, the fresh connection is
     * retired instead of stored so it can never be handed to the dead caller.
     */
    async function establishTracked(
        url: ParsedUrl,
        profile: BrowserProfile,
        proxy: ProxyConfig | undefined,
        signal: AbortSignal | undefined,
    ): Promise<PooledConnection> {
        const key = poolKey(url, proxy);
        let opened: Transport | undefined;
        let socket: Socket | undefined;
        let aborted = false;
        const pending: PendingDial = {
            abort: (): void => {
                aborted = true;
                if (socket !== undefined) {
                    // Forceful, not a graceful half-close: a silent or
                    // blackholed TLS peer never answers `end()`, and this
                    // socket must not outlive the request (#111).
                    socket.destroy();
                } else if (opened !== undefined) {
                    // Test-seam transports have no raw socket; their close is
                    // the only teardown available.
                    void opened.close();
                }
            },
        };
        pendingDials.add(pending);
        const onAbort = (): void => {
            pending.abort();
        };
        signal?.addEventListener("abort", onAbort, { once: true });
        try {
            const pooled = await establishAndStore(
                url,
                profile,
                proxy,
                (transport) => {
                    opened = transport;
                    // The abort may have landed while DNS/connect was still
                    // pending; a transport that appears afterwards belongs to
                    // an aborted dial and must not be established on.
                    if (aborted) {
                        void transport.close();
                    }
                },
                // Only a dial the caller can cancel needs the raw-socket
                // handle: the capture wraps the injected Net, and callers
                // without a cancellation signal keep the exact adapter they
                // passed (its identity is part of the plumbing contract).
                signal === undefined
                    ? undefined
                    : (rawSocket) => {
                          socket = rawSocket;
                          // Same late-arrival race for the socket: tear it
                          // down once the LOCAL TCP handshake settles. It is
                          // usually still connecting here (an abort during
                          // DNS), and destroying a connecting socket leaves
                          // the peer with a vanished SYN; after `connect` the
                          // peer sees the connection end instead. A connect
                          // that never completes is bounded by the transport's
                          // own connect deadline.
                          if (aborted) {
                              rawSocket.once("connect", () => {
                                  rawSocket.destroy();
                              });
                          }
                      },
            );
            if (aborted) {
                // The establishment won the race against its own abort and
                // stored an entry; a drained/timed-out dial must not leave
                // that connection reachable in the pool.
                if (pool.get(key) === pooled) {
                    clearIdleTimer(key);
                    pool.delete(key);
                }
                retireUnpooled(pooled);
                throw new FetchError("connection dial aborted", { details: { reason: "dial-aborted" } });
            }
            // A freshly dialed connection goes straight to its caller: mark it
            // in flight so a concurrent HTTP/1.1 take cannot share the socket
            // before the first request finishes.
            pooled.inFlight = true;
            return pooled;
        } finally {
            signal?.removeEventListener("abort", onAbort);
            pendingDials.delete(pending);
        }
    }

    return {
        getConnection(url, profileId, proxy, signal): Promise<PooledConnection> {
            const key = poolKey(url, proxy);
            const existing = pool.get(key);
            if (existing !== undefined) {
                // Liveness at handout, on BOTH surfaces: the raw dial (socket
                // closed between release and this take) and the EFFECTIVE
                // transport (TLS stream dead while the raw socket still
                // looks open — browsers never reuse a socket they know is
                // dead, so neither do we).
                if (isTransportOpen(existing.rawTransport) && isTransportOpen(existing.transport)) {
                    // HTTP/1.1 is serial: a connection carrying a request is
                    // EXCLUSIVE. Handing it to a second taker would put two
                    // request heads on one socket and let http1's single shared
                    // read buffer pair responses with the wrong request, so a
                    // concurrent take falls through and dials its own
                    // connection (which storeEstablished leaves unpooled rather
                    // than overwriting the live incumbent). HTTP/2 multiplexes
                    // streams, so its sessions stay shareable.
                    const http1InUse = existing.protocol === "http1" && existing.inFlight;
                    if (!http1InUse) {
                        // The connection is now in use — stop its idle TTL so it is not
                        // evicted mid-request. It is restarted when returned to the pool.
                        clearIdleTimer(key);
                        // This handout IS a reuse: an entry in the pool got there by
                        // a previous request releasing it, so the taker is speaking
                        // on a keep-alive connection that already served traffic.
                        // That is the stale-connection-resend precondition (Chromium's
                        // stream_->IsConnectionReused(), http_network_transaction.cc
                        // ShouldResendRequest) — the flag lives on the connection
                        // itself (see PooledConnection doc) and only the pool writes
                        // it, monotonic false → true. A fresh dial below never sets
                        // it, so the dispatch loop can tell the two apart.
                        existing.reused = true;
                        existing.inFlight = true;
                        return Promise.resolve(existing);
                    }
                } else {
                    // Dead entry: the server closed the connection between release
                    // and this take and the close event has not been processed yet
                    // (or was lost). Discard it and dial fresh below — the caller
                    // gets one transparent redial inside the SAME take and never
                    // sees the dead connection. No await has run since the pool.get
                    // above, so this discard cannot race another pool mutation.
                    discardDeadEntry(key, existing);
                }
            }
            const profile = profileId === undefined ? fallbackProfile : (lookupProfile(profileId) ?? fallbackProfile);
            return establishTracked(url, profile, proxy, signal);
        },
        release(url: ParsedUrl, proxy: ProxyConfig | undefined, pooled: PooledConnection): void {
            const key = poolKey(url, proxy);
            // The request is done with the connection either way; clear the
            // exclusivity mark so a later HTTP/1.1 take may reuse it.
            pooled.inFlight = false;
            if (pool.get(key) === pooled) {
                // The borrowed connection is still the pooled entry: restart
                // its idle TTL. The timer tracks the entry, so a connection
                // that lost its entry (dead-discard, replace, teardown) can
                // never re-arm a timer that belongs to a NEWER connection.
                startIdleTimer(key);
                return;
            }
            // Not the pooled entry: a one-shot from a lost establish race, or
            // an entry that died or was replaced while borrowed. Either way
            // there is no entry to return to — retire the connection.
            retireUnpooled(pooled);
        },
        teardown(url: ParsedUrl, proxy: ProxyConfig | undefined, pooled: PooledConnection): void {
            teardownBorrowed(poolKey(url, proxy), pooled);
        },
        async drain(): Promise<void> {
            const entries = Array.from(pool.entries());
            pool.clear();
            for (const timer of idleTimers.values()) {
                clock.clearTimeout(timer);
            }
            idleTimers.clear();
            // Dials still in flight are in no map; destroy their sockets too,
            // or a close() would leave every pending handshake running (#111).
            const inFlight = Array.from(pendingDials);
            pendingDials.clear();
            for (const dial of inFlight) {
                dial.abort();
            }
            await Promise.all(entries.map(([, pooled]) => closePooled(pooled)));
        },
    };
}
