/**
 * Protocol dispatch for @browsercore/fetch.
 *
 * Per-protocol request encoding: takes a parsed URL + headers + body and drives
 * an {@link Http1Connection} or {@link Http2Connection} to produce a decoded
 * {@link FetchResponse}. Also owns {@link establishConnection}, the ALPN-driven
 * branch that lifts a TLS-terminated transport into a pooled protocol connection.
 */

// Connection-establishment + request dispatch composes every protocol layer.
/* eslint-disable import/max-dependencies */

import { connect as connectTransport } from "@browsercore/transport";
import type {
    CompressionProvider,
    CryptoProvider,
    EventProvider,
    Net,
    DnsResolver,
    ProxyConfig,
    Transport,
} from "@browsercore/contracts";
import { connectViaProxy } from "@browsercore/proxy";
import { connectTls, TlsHandshakeError, type TlsConnection } from "@browsercore/tls";
import {
    connectHttp1,
    type HeaderCasing,
    type Http1Connection,
    type Http1ConnectionId,
    type HttpMethod,
    type HttpRequest,
    type InformationalResponseHook,
} from "@browsercore/http1";
import { connectHttp2, type Http2Connection, type Http2Options, type OnResponseHeaders, type PrefacePingOptions } from "@browsercore/http2";
import type { BrowserProfile } from "@browsercore/profiles";
import { FetchError, ProtocolError, wrapProxyError } from "./errors.js";
import { InternalEventEmitter } from "./internal-emitter.js";
import { proxyDialPlatform } from "./proxy.js";
import {
    ALPN_PROTOCOLS,
    applyHttp2DefaultHeaders,
    profileHttp2Config,
    profileToTlsConfig,
} from "./profile.js";
import { adaptTlsToTransport } from "./tls-adapter.js";
import { bodyKind, buildResponse, readContentEncoding } from "./response.js";
import { defaultPort, originString, requestTarget } from "./url.js";
import type { FetchResponse, ParsedUrl, TlsPolicy } from "./types.js";

/**
 * RFC 9113 §8.2.2 connection-specific header fields, forbidden on an HTTP/2
 * request. `buildHeaders` adds the profile's `Connection` for the HTTP/1.1
 * wire, and a caller may pass any of these explicitly; {@link dispatchHttp2}
 * drops them (like `host`, which the protocol forbids outright).
 */
const H2_FORBIDDEN_HEADER_FIELDS: ReadonlySet<string> = new Set([
    "connection",
    "proxy-connection",
    "keep-alive",
    "transfer-encoding",
    "upgrade",
]);

/**
 * TLS alert description `no_application_protocol` (RFC 8446 §B.2): the server
 * rejected the ClientHello because none of the offered ALPN protocols was
 * acceptable. Distinct from every other handshake alert.
 */
const NO_APPLICATION_PROTOCOL_ALERT = 120;

/**
 * Whether a failed handshake is the server's ALPN rejection.
 *
 * @browsercore/tls carries the peer alert structurally on its typed
 * {@link TlsHandshakeError.receivedAlert}; branching on the numeric
 * description keeps this independent of the rendered message text.
 */
function isAlpnRejection(error: unknown): error is TlsHandshakeError {
    return error instanceof TlsHandshakeError && error.receivedAlert?.description === NO_APPLICATION_PROTOCOL_ALERT;
}

/** Set of HTTP methods the fetch surface accepts (exhaustive over FetchMethod). */
const FETCH_METHODS: ReadonlySet<string> = new Set([
    "GET",
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "HEAD",
    "OPTIONS",
]);

/** Validate a method string and narrow it to the http1 wire {@link HttpMethod}. */
function asHttpMethod(method: string): HttpMethod {
    if (!FETCH_METHODS.has(method)) {
        throw new FetchError(`unsupported HTTP method: ${method}`, { details: { method } });
    }
    // Every FetchMethod value is a valid HttpMethod (http1 additionally allows
    // TRACE/CONNECT, which fetch does not expose).
    return method as HttpMethod;
}

/**
 * A pooled protocol connection (HTTP/1.1 or HTTP/2). The protocol-specific
 * implementation is reachable through the `protocol` discriminant.
 *
 * `transport` is the EFFECTIVE transport the protocol layer actually speaks
 * on — the TLS adapter for `https:` targets (where the raw TCP socket can
 * outlive the TLS stream: the TLS layer dies silently without any TCP-level
 * close event), the raw transport itself for plain `http:` and the test-seam
 * factory path. The pool consults it for liveness at handout (a dead TLS
 * stream must never be handed out, matching browsers' socket-liveness check)
 * and watches its `close` event to evict entries that die while idle.
 *
 * `rawTransport` is the transport BELOW the effective one — the TCP dial, the
 * proxy-tunneled stream, or the test-seam factory transport this connection
 * was established over (the same object as `transport` on the plain paths).
 * The pool force-closes THIS transport when a request tears its connection
 * down: it is that connection's own socket, so the close unblocks exactly the
 * request(s) holding it and cannot reach a different connection that a
 * concurrent establish pooled under the same key afterwards. Liveness at
 * handout checks both surfaces (a dead dial below a live-looking adapter, or
 * the reverse, must never be handed out).
 *
 * `reused` is the stale-connection-resend signal (Chromium's
 * `stream_->IsConnectionReused()`, net/http/http_network_transaction.cc):
 * false for a connection dialed for the current take, true once the pool
 * hands out an entry that was already in the pool — i.e. a keep-alive
 * connection a previous request released. It is the connection's OWN history
 * (exactly how Chromium models it: stream state, not transaction state), so
 * it lives here rather than in a wrapper — that keeps connection identity
 * stable for callers holding the reference across takes. The field is
 * monotonic false → true and the pool is its only writer.
 *
 * `inFlight` marks a connection a request is currently using. HTTP/1.1 has
 * no multiplexing — http1's `request()` is serial over one shared read
 * buffer — so the pool must hand a connection to exactly ONE request at a
 * time; a concurrent taker establishes another connection instead of
 * interleaving its bytes with the in-flight request's. HTTP/2 multiplexes
 * streams, so the flag is informational there: the pool still hands a live
 * session to every taker. Both fields are mutable and the pool is their only
 * writer.
 */
export type PooledConnection =
    | {
          readonly protocol: "http1";
          readonly id: Http1ConnectionId;
          readonly conn: Http1Connection;
          readonly transport: Transport;
          readonly rawTransport: Transport;
          reused: boolean;
          inFlight: boolean;
      }
    | {
          readonly protocol: "http2";
          readonly id: string;
          readonly conn: Http2Connection;
          readonly transport: Transport;
          readonly rawTransport: Transport;
          reused: boolean;
          inFlight: boolean;
      };

/**
 * Dispatch a request over an HTTP/1.1 connection.
 *
 * `onInformationalResponse` is the stale-connection-resend signal's http1 half
 * (http1 0.2.8): it fires for each interim (1xx) response drained before the
 * final one, which is exactly the point Chromium's `HasReceivedResponse()`
 * turns true — after a 1xx the transaction resets `response_.headers` to a
 * fresh non-null object (http_network_transaction.cc ≈1676) so
 * `ShouldResendRequest()` returns false and a later death must SURFACE. The
 * dispatch loop passes a hook that records "response started"; a request that
 * rejects with the flag still false died before any response and MAY qualify
 * for a transparent resend. Omitting the hook is zero behaviour change.
 */
export async function dispatchHttp1(
    conn: Http1Connection,
    url: ParsedUrl,
    method: string,
    headers: Map<string, string>,
    body: Uint8Array | string | undefined,
    compression: CompressionProvider | undefined,
    /**
     * Header-name casing mode to apply on the wire (impersonation). When
     * omitted, the http1 layer applies its own default. Sourced from
     * {@link profileHttp1Config}.
     */
    headerCasing?: HeaderCasing,
    onInformationalResponse?: InformationalResponseHook,
): Promise<FetchResponse> {
    const wireHeaders = new Map(headers);
    if (!wireHeaders.has("host")) {
        wireHeaders.set(
            "host",
            url.port === defaultPort(url.scheme) ? url.host : `${url.host}:${url.port}`,
        );
    }
    // http1's serializer appends the body verbatim and leaves content-length
    // (or chunked transfer-encoding) to the caller. Without it the peer cannot
    // delimit the body, so leftover bytes bleed into the next keep-alive
    // request. Set content-length unless the caller supplied their own.
    if (body !== undefined && !wireHeaders.has("content-length") && !wireHeaders.has("transfer-encoding")) {
        const bodyBytes = typeof body === "string" ? new TextEncoder().encode(body) : body;
        wireHeaders.set("content-length", String(bodyBytes.length));
    }
    // Build the request with the impersonation casing threaded through. The
    // conditional spreads keep `headerCasing`/`onInformationalResponse` absent
    // (not `undefined`) when not supplied — required under
    // exactOptionalPropertyTypes.
    const request: HttpRequest = {
        method: asHttpMethod(method),
        url: requestTarget(url),
        headers: wireHeaders,
        body: bodyKind(body),
        ...(headerCasing === undefined ? {} : { headerCasing }),
        ...(onInformationalResponse === undefined ? {} : { onInformationalResponse }),
    };
    const response = await conn.request(request);
    // HTTP/1.1 decompresses the body in its `_decodeBody` based on the
    // `content-encoding` header — leave `encoding` unset so we don't
    // decompress twice.
    return buildResponse(
        originString(url) + requestTarget(url),
        response.statusCode,
        response.statusText,
        response.headers,
        response.body,
        undefined,
        compression,
    );
}

/**
 * Dispatch a request over an HTTP/2 connection.
 *
 * `onResponseHeaders` is the stale-connection-resend signal's http2 half
 * (http2 0.2.17): it fires exactly once when the stream has decoded its
 * response HEADERS — including an informational 1xx — which is the point
 * Chromium's `HasReceivedResponse()` marks. The dispatch loop passes a hook
 * that records "response started"; a request that rejects with the flag still
 * false died before any response and MAY qualify for a transparent resend,
 * one that rejects (or dies) after it must surface. Omitting the hook is zero
 * behaviour change.
 */
export async function dispatchHttp2(
    conn: Http2Connection,
    url: ParsedUrl,
    method: string,
    headers: Map<string, string>,
    body: Uint8Array | string | undefined,
    compression: CompressionProvider | undefined,
    /**
     * The active browser profile, threaded from the dispatch loop. Its h2-only
     * default headers are applied HERE — see {@link applyHttp2DefaultHeaders}
     * for why they cannot be applied in the shared header assembly. Undefined
     * (profile-less client) → nothing is applied.
     */
    profile?: BrowserProfile,
    onResponseHeaders?: OnResponseHeaders,
): Promise<FetchResponse> {
    const wireHeaders = new Map(headers);
    if (!wireHeaders.has(":method")) {
        wireHeaders.set(":method", method);
    }
    if (!wireHeaders.has(":path")) {
        wireHeaders.set(":path", requestTarget(url));
    }
    if (!wireHeaders.has(":scheme")) {
        wireHeaders.set(":scheme", url.scheme);
    }
    if (!wireHeaders.has(":authority")) {
        wireHeaders.set(
            ":authority",
            url.port === defaultPort(url.scheme) ? url.host : `${url.host}:${url.port}`,
        );
    }
    // RFC 9113 §8.3.6: `:authority` REPLACES the http/1.1 `host` header — no
    // browser sends `host` over h2, and nginx-based edges deterministically 400
    // a regular `host` header on an h2 request (live-confirmed WAF trigger).
    // buildHeaders adds `host` for the http/1.1 path (where it is required);
    // this is the single place it is stripped for the h2 wire. Applies even to
    // a caller-supplied `host` — the spec forbids the header on this protocol,
    // not just our auto-generated copy of it.
    wireHeaders.delete("host");
    // RFC 9113 §8.2.2: connection-specific fields are forbidden on HTTP/2
    // (the same correction as `host` above). buildHeaders adds the profile's
    // `connection` for the HTTP/1.1 wire; it must never reach a HEADERS frame.
    for (const name of H2_FORBIDDEN_HEADER_FIELDS) {
        wireHeaders.delete(name);
    }
    // The profile's h2-only default headers (`priority: u=0, i` on chrome-140,
    // `te: trailers` on firefox-135) are applied HERE, next to the host
    // correction — real browsers send them on every HTTP/2 request but never
    // on HTTP/1.1, and this dispatcher is the only h2-only stop on the path
    // (the shared header assembly runs before ALPN and feeds both protocols).
    // Explicit headers win; the default never overwrites or duplicates one.
    if (profile !== undefined) {
        applyHttp2DefaultHeaders(wireHeaders, profile);
    }
    // The conditional spread keeps `onResponseHeaders` absent (not undefined)
    // when no hook was supplied — required under exactOptionalPropertyTypes.
    const response = await conn.request({
        method,
        scheme: url.scheme,
        authority: url.port === defaultPort(url.scheme) ? url.host : `${url.host}:${url.port}`,
        path: requestTarget(url),
        headers: wireHeaders,
        body: typeof body === "string" ? new TextEncoder().encode(body) : body,
        ...(onResponseHeaders === undefined ? {} : { onResponseHeaders }),
    });
    // HTTP/2 does not touch content-encoding, so the body arrives still
    // compressed — decompress it here using the response's `content-encoding`.
    return buildResponse(
        originString(url) + requestTarget(url),
        response.statusCode,
        "",
        response.headers,
        response.body,
        readContentEncoding(response.headers),
        compression,
    );
}

/**
 * Establish a protocol connection (HTTP/1.1 or HTTP/2) over a TLS transport —
 * the `https:` branch of the dial path. ALPN picks the wire protocol; `http:`
 * targets never reach here (they go to
 * {@link establishHttp1OverTransport} instead — h2 is TLS-only in practice).
 *
 * `events` and `crypto` are injected — fetch never provides its own
 * EventProvider or CryptoProvider; browsersmith (the composition root) is
 * the sole source of both. No fallback.
 */
export async function establishConnection(
    transport: Transport,
    profile: BrowserProfile,
    serverName: string,
    events: EventProvider,
    crypto: CryptoProvider,
    compression: CompressionProvider | undefined,
    /**
     * Client-level trust anchors (raw DER root certificates) — the client
     * resolves + freezes them once, at `createClient`, and every https dial
     * (direct and proxied) threads the same copy here. They are one source in
     * the resolution order; when absent the resolved `tls` policy carries
     * whatever source won (the runtime store included). Absent or empty → the
     * key is OMITTED from the connectTls options (never passed as `undefined`).
     */
    trustAnchors?: readonly Uint8Array[],
    /**
     * Opt-in preface-PING connection check (@browsercore/http2 ≥ 0.2.16,
     * Chromium's MaybeSendPrefacePing) threaded verbatim onto every h2
     * connection this dial establishes. Absent → the key is OMITTED from the
     * Http2Options (never passed as `undefined`), which leaves the check OFF
     * — the wire behaviour http2 shipped before the option existed.
     */
    prefacePing?: PrefacePingOptions,
    /**
     * The client-resolved certificate-verification policy
     * (`FetchClientOptions.tls` — a {@link TlsPolicy}): the
     * @browsercore/tls surface that package documents as caller policy,
     * validated + resolved once at `createClient` (surface keys checked, an
     * absent mode defaulted to `"chrome"`, anchors copied + frozen, runtime
     * root store resolved when a verifying mode needs it) and threaded from
     * here on — fetch adds no opinion of its own at the dial; this is where
     * the policy lands. Every policy key is conditional, so an unresolved key
     * stays ABSENT (not `undefined`).
     */
    tlsPolicy?: TlsPolicy,
): Promise<PooledConnection> {
    const tlsConfig = profileToTlsConfig(profile, serverName);
    const tlsOptions = {
        transport,
        serverName,
        profile: tlsConfig,
        alpnProtocols: ALPN_PROTOCOLS,
        events,
        crypto,
        // RFC 8879: with a provider the ClientHello advertises
        // compress_certificate (27) and CompressedCertificate replies are
        // expanded; without one, the tls layer strips ext 27 itself.
        ...(compression === undefined ? {} : { compression }),
        // Client-level chain verification: with anchors the tls layer builds
        // the chain to one of them and validates it per its
        // certificate-validation rules (see the certificate-validation notes
        // in that package's README), on top of the hostname check it always
        // performs. The conditional spread keeps the key ABSENT (not
        // `undefined`) under exactOptionalPropertyTypes when there are none.
        ...(trustAnchors === undefined || trustAnchors.length === 0 ? {} : { trustAnchors }),
        // The resolved certificate-policy surface — verification mode,
        // sub-policy, and any anchors the resolution settled on. Each key is
        // conditional, so an unresolved key stays ABSENT (not `undefined`).
        // Conflicting option combinations are tls's typed option error,
        // raised before any transport I/O.
        ...(tlsPolicy === undefined
            ? {}
            : {
                  ...(tlsPolicy.certificateVerification === undefined
                      ? {}
                      : { certificateVerification: tlsPolicy.certificateVerification }),
                  ...(tlsPolicy.certificatePolicy === undefined
                      ? {} : { certificatePolicy: tlsPolicy.certificatePolicy }),
                  ...(tlsPolicy.trustAnchors === undefined ? {} : { trustAnchors: tlsPolicy.trustAnchors }),
              }),
    };
    let tls: TlsConnection;
    try {
        tls = await connectTls(tlsOptions);
    } catch (cause) {
        // An ALPN mismatch is a protocol negotiation failure, not a generic
        // connection error: surface fetch's typed ProtocolError with the
        // offered list (#115). The TLS error stays on `cause`, so the alert
        // detail remains reachable.
        if (isAlpnRejection(cause)) {
            throw new ProtocolError(
                `ALPN negotiation failed: the server rejected the offered protocols [${tlsConfig.alpnProtocols.join(", ")}]`,
                { offeredProtocols: [...tlsConfig.alpnProtocols], cause },
            );
        }
        throw cause;
    }
    const alpn = tls.alpnProtocol;
    // Adapt the TLS connection to the Transport interface for the HTTP layer.
    // The adapter owns a private event bus, so no EventProvider is threaded
    // through here — close/error forwarded from the TLS connection land on the
    // adapter's private emitter, never the shared injected bus. Its pump
    // delivers decrypted records to the push-driven http1 layer below (http2
    // keeps pulling through read()).
    const httpTransport = adaptTlsToTransport(tls);
    if (alpn === "h2") {
        // Seed the connection preface with the profile's full HTTP/2
        // configuration: SETTINGS values plus the impersonation vectors
        // (SETTINGS order, GREASE, connection WINDOW_UPDATE, pseudo-header
        // order, regular-header order, preface PRIORITY frames, request
        // HEADERS priority block). The peer observes our advertised limits
        // AND our fingerprint shape from the first bytes.
        const h2config = profileHttp2Config(profile);
        const h2options: Http2Options = {
            transport: httpTransport,
            initialSettings: h2config.settings,
            settingsOrder: h2config.settingsOrder,
            settingsGrease: h2config.grease,
            // Absent (not `undefined`) when the profile carries no increment:
            // the http2 layer sends a connection WINDOW_UPDATE whenever the
            // option is present, and a zero increment is a wire violation
            // peers answer with GOAWAY (RFC 9113 §6.9 — the #79 failure).
            ...(h2config.connectionWindowUpdate === undefined
                ? {}
                : { connectionWindowUpdate: h2config.connectionWindowUpdate }),
            // The profile-declared HEADERS priority block: set → EVERY request
            // HEADERS frame on this connection carries the PRIORITY flag and
            // the 5-byte block before the fragment. The PRIORITY flag and
            // block ride on every request HEADERS alongside END_HEADERS;
            // END_STREAM does not (a bodyless GET sends flags 0x25, a request
            // with a body 0x24). Absent (not `undefined`)
            // when the profile declares none — no PRIORITY flag, no block,
            // the exact shape the http2 layer emitted without the option.
            ...(h2config.headersPriority === undefined
                ? {}
                : { initialPriority: h2config.headersPriority }),
            priorityFrames: h2config.priorityFrames,
            pseudoHeaderOrder: h2config.pseudoHeaderOrder,
            // Regular-header order for request HEADERS frames: the profile's
            // HTTP/1.1 serialization order minus the h1-only headers (see
            // ProfileHttp2Config.headerOrder). Headers not named by it — the
            // h2-only `priority` default, cookies, caller extras — append
            // after, which is real Chrome's shape
            // (`… accept-encoding, accept-language, priority`).
            headerOrder: h2config.headerOrder,
            events,
            crypto,
            // Opt-in preface PING: absent (not `undefined`) when the option is
            // off, so the http2 layer sees exactly the options object it
            // always did and the check stays OFF by default.
            ...(prefacePing === undefined ? {} : { prefacePing }),
        };
        const conn = await connectHttp2(h2options);
        // Settings are seeded into the connection preface via initialSettings
        // above; they cannot be mutated post-connect (see profile.ts).
        // reused starts false — a freshly dialed connection, by definition.
        return { protocol: "http2", id: conn.id, conn, transport: httpTransport, rawTransport: transport, reused: false, inFlight: false };
    }
    // Default to HTTP/1.1 when ALPN is missing or selects http/1.1.
    // Thread the compression provider as the decompression backend: the
    // profile-driven `accept-encoding` default makes compressed http/1.1
    // responses the normal case, and http1 raises ContentEncodingError when
    // it has no provider to decode them with.
    const conn = await connectHttp1({
        transport: httpTransport,
        ...(compression === undefined ? {} : { decompressionProvider: compression }),
    });
    // The EFFECTIVE transport is the TLS adapter (see PooledConnection doc):
    // its state tracks the TLS stream, which can die without any TCP-level
    // close on the raw dial below.
    // reused starts false — a freshly dialed connection, by definition.
    return { protocol: "http1", id: conn.id, conn, transport: httpTransport, rawTransport: transport, reused: false, inFlight: false };
}

/**
 * Establish an HTTP/1.1 connection directly over a plaintext transport — the
 * dial path for `http:` targets (#78: no TLS adapter, no ALPN) and for the
 * `transportFactory` test seam.
 *
 * `compression` is threaded exactly like the real TLS path does in
 * {@link establishConnection}: the resolved options/platform provider becomes
 * http1's `decompressionProvider`, so a gzip/deflate/br response decodes the
 * same way over both dial paths. When the provider is absent in both, it stays
 * absent here — http1 then raises ContentEncodingError on a compressed
 * response (same semantics as the real path without a provider) instead of
 * handing back corrupt bytes.
 */
export async function establishHttp1OverTransport(
    transport: Transport,
    compression: CompressionProvider | undefined,
): Promise<PooledConnection> {
    const conn = await connectHttp1({
        transport,
        ...(compression === undefined ? {} : { decompressionProvider: compression }),
    });
    // Plain-http/seam effective transport IS this transport (no TLS layer in
    // between — see PooledConnection doc).
    // reused starts false — a freshly dialed connection, by definition.
    return { protocol: "http1", id: conn.id, conn, transport, rawTransport: transport, reused: false, inFlight: false };
}

/**
 * Open a raw TCP transport to the parsed URL's host/port.
 *
 * `net`/`dns` are provided by the Platform object threaded through the
 * options chain (client → pool → dispatch). No fallback to a global
 * singleton — that would re-introduce a hard wire from fetch → transport.
 */
export function openTcpTransport(url: ParsedUrl, net: Net | undefined, dns: DnsResolver | undefined, events: EventProvider | undefined): Promise<Transport> {
    if (net === undefined || dns === undefined) {
        throw new FetchError(
            "openTcpTransport requires net and dns adapters. " +
                "Pass a Platform through FetchClientOptions so they flow down.",
        );
    }
    if (events === undefined) {
        throw new FetchError(
            "openTcpTransport requires an events provider. " +
                "Pass a Platform through FetchClientOptions so events flow down.",
        );
    }
    return connectTransport({ host: url.host, port: url.port, net, dns, events });
}

/**
 * Open a raw TCP transport for a PLAIN-HTTP target (#78).
 *
 * Same dial as {@link openTcpTransport} (same net/dns requirement and error
 * paths) except the transport is built with a PRIVATE event bus: a
 * TcpTransport's event surface IS the EventProvider it was constructed
 * with, and the plain-http path hands the transport directly to the HTTP/1.1
 * layer — on the shared platform bus, one connection's data/close events
 * would reach every http1 connection on that bus (cross-talk; a one-shot
 * client's close tore down another client's in-flight request). Same
 * rationale as the TLS adapter's private emitter (tls-adapter.ts).
 */
export function openPlainTcpTransport(url: ParsedUrl, net: Net | undefined, dns: DnsResolver | undefined): Promise<Transport> {
    return openTcpTransport(url, net, dns, new InternalEventEmitter());
}

/**
 * Open a transport to the parsed URL's host/port THROUGH a proxy.
 *
 * Dials the PROXY's host:port via the platform net adapter and lets
 * `connectViaProxy` run the scheme-appropriate tunnel (HTTP CONNECT, or
 * SOCKS5 with client-side DNS; SOCKS5h resolves on the proxy, so the origin
 * hostname is never resolved locally). The returned transport is the tunneled
 * stream — TLS layers over it end-to-end with the origin.
 *
 * Unlike {@link openTcpTransport} no `dns` is required up front: only the
 * `socks5` scheme resolves client-side, and the proxy dialer raises its own
 * typed error (mapped below) when a resolver it needs is absent. Proxy
 * failures are wrapped into {@link FetchProxyError} at this boundary with the
 * original `kind` preserved; other errors propagate unchanged.
 */
export async function openProxiedTransport(
    url: ParsedUrl,
    proxy: ProxyConfig,
    net: Net | undefined,
    dns: DnsResolver | undefined,
): Promise<Transport> {
    if (net === undefined) {
        throw new FetchError(
            "openProxiedTransport requires a net adapter. " +
                "Pass a Platform through FetchClientOptions so it flows down.",
        );
    }
    try {
        const tunneled = await connectViaProxy(
            proxy,
            { host: url.host, port: url.port },
            proxyDialPlatform(net, dns),
        );
        return tunneled;
    } catch (err) {
        throw wrapProxyError(err, { url: originString(url) });
    }
}
