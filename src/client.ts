/**
 * FetchClient — connection pooling + cookie jar integration + profile loading.
 *
 * Top of the dependency stack. Dispatches requests over the best available
 * protocol (h2 vs h1.1 via ALPN) and follows the configured redirect policy.
 *
 * Wire format (per PLAN.md):
 *   1. Parse + validate the URL (scheme, host, port, path).
 *   2. Establish a TCP transport, then TLS with ALPN ["h2", "http/1.1"].
 *   3. Branch on the ALPN-negotiated protocol: instantiate an HTTP/2 session
 *      or an HTTP/1.1 connection.
 *   4. Apply the requested browser profile (TLS + HTTP defaults) before the
 *      first dispatch.
 *   5. Encode + send the request, decode the response, handle redirects and
 *      Set-Cookie per the active policy.
 */

// Top-of-stack orchestrator: legitimately composes many internal modules.
/* eslint-disable import/max-dependencies */

import type {
    CompressionProvider,
    CryptoProvider,
    EventProvider,
    Net,
    DnsResolver,
    Platform,
    ProfileId,
    ProxyConfig,
    Transport,
} from "@browsercore/contracts";
import { createCookieJar, CookieDomainError, type CookieJar } from "@browsercore/cookies";
import { getProfile, type BrowserProfile } from "@browsercore/profiles";
import { AbortError, FetchConfigError, FetchError, FetchTimeoutError, RedirectError, ensureFetchError } from "./errors.js";
import type { PrefacePingOptions } from "@browsercore/http2";
import type { CertificatePolicy } from "@browsercore/tls";
import { dispatchHttp1, dispatchHttp2, type PooledConnection } from "./dispatch.js";
import { createPool, type ConnectionPool, type PoolOptions } from "./pool.js";
import {
    REQUEST_RESEND_EVENT,
    classifyResend,
    errorKindChain,
    type RequestResendEvent,
    type ResendBudgetClass,
    type ResendRetryReason,
    type WireProtocol,
} from "./retry.js";
import {
    applyAcceptEncodingDefault,
    applyHttp1Profile,
    profileHttp1Config,
} from "./profile.js";
import { METHODS_PRESERVED_ON_303, isRedirectStatus, resolveRedirectPolicy } from "./redirect.js";
import { assertNever, createId } from "./utils.js";
import { cookieUrl, defaultPort, originString, parseUrl, requestTarget, resolveRedirectUrl } from "./url.js";
import { systemClock, type Clock, type FetchOptions, type FetchRequestId, type FetchResponse, type ParsedUrl, type RedirectPolicy, type TlsPolicy, type TimerHandle } from "./types.js";

/** Default request timeout in milliseconds. */
const DEFAULT_TIMEOUT_MS = 30_000;

/**
 * Default for the stale-connection resend opt-in: resending is ON by default,
 * matching the browser behaviour this implements (Chromium resends
 * unconditionally; the option exists so a caller can pin the old, surfacing
 * behaviour for a single request or a whole client).
 */
const DEFAULT_RETRY_ON_STALE_CONNECTION = true;

/** Options for {@link createClient}. */
export interface FetchClientOptions {
    /** Default cookie jar applied to every request (overridable per-call). */
    readonly cookieJar?: CookieJar;
    /** Default profile applied to every request (overridable per-call). */
    readonly profile?: ProfileId;
    /** Default redirect policy. */
    readonly redirectPolicy?: RedirectPolicy;
    /**
     * Default proxy every request is tunneled through (HTTP CONNECT or
     * SOCKS5/5h via @browsercore/proxy) unless the request overrides it with
     * its own `proxy`. Proxied connections are pooled per origin+proxy pair.
     */
    readonly proxy?: ProxyConfig;
    /** Default request timeout in ms. */
    readonly timeoutMs?: number;
    /**
     * Idle pool eviction timeout in ms. A pooled connection that goes unused
     * for this duration is closed and evicted. Pass 0 to disable idle eviction.
     * Default 30_000.
     */
    readonly idleTimeoutMs?: number;
    /**
     * Platform composition root. The single decoupled way to inject runtime
     * dependencies. When provided, `net`/`dns`/`events` default to
     * `platform.network.tcp`/`platform.network.dns`/`platform.events` unless
     * explicitly overridden. No protocol-to-protocol hard wires.
     */
    readonly platform?: Platform;
    /**
     * Platform event provider. Injected from `platform` by default; set this
     * only to override a single adapter. No fallback — fetch never provides
     * its own EventProvider; browsersmith (the composition root) is the sole
     * source.
     */
    readonly events?: EventProvider;
    /**
     * Platform-provided TCP implementation. Injected from `platform` by
     * default; set this only to override a single adapter.
     */
    readonly net?: Net;
    /**
     * Platform-provided DNS resolver. Injected from `platform` by default;
     * set this only to override a single adapter.
     */
    readonly dns?: DnsResolver;
    /**
     * Platform crypto provider. Injected from `platform` by default; set this
     * only to override a single adapter. Required for the real-TCP path
     * (TLS handshake + HTTP/2); the test seam (`transportFactory`) bypasses it.
     */
    readonly crypto?: CryptoProvider;
    /**
     * Platform compression provider. Injected from `platform` by default; set
     * this only to override a single adapter. Used to decompress response
     * bodies (HTTP/2 does not decompress content-encoding).
     */
    readonly compression?: CompressionProvider;
    /**
     * Time + timer source — the canonical `Clock` from
     * `@browsercore/contracts`. Every timer fetch arms (the whole-request
     * timeout, pool idle eviction) routes through it. Injected from
     * `platform.time` by default; set this only to override the single
     * adapter. Defaults to {@link systemClock} (platform globals) when
     * neither is provided. Inject a manual-advance Clock in tests to fire
     * timeouts at exact virtual instants with zero real timers.
     */
    readonly clock?: Clock;
    /**
     * Default stale-connection resend opt-in. When true (the default), a
     * request that fails on a REUSED connection before ANY response headers —
     * the keep-alive reuse race — is transparently resent on a fresh
     * connection with byte-identical bytes, per Chromium's
     * ShouldResendRequest (net/http/http_network_transaction.cc). See the
     * "Resending on a stale connection" README section for the full rule
     * (budgets, the 408 rule, the event). `false` pins the old behaviour:
     * every failure surfaces, one dial per request.
     */
    readonly retryOnStaleConnection?: boolean;
    /**
     * Raw DER-encoded trust-anchor (root) certificates for the DEFAULT
     * Chrome-style verification every TLS connection this client makes
     * (direct or proxied — TLS always terminates at the origin) runs: the
     * server's chain is built to one of these anchors and validated according
     * to @browsercore/tls's certificate-validation rules (see the
     * certificate-validation notes in that package's README for the exact
     * checks and limitations), in addition to the hostname check. Absent or
     * empty is NOT "verification off": it means "no explicit anchor source",
     * and the next source in the order below applies — ending at the runtime
     * root store, and raising {@link FetchConfigError} at createClient when no
     * source exists anywhere.
     *
     * The anchors are copied + frozen at {@link createClient}: later mutation
     * of the caller's array or buffers never changes what is verified. Each
     * entry must be a non-empty one-byte-per-element array view of the DER
     * bytes — a `Uint8Array` (any realm), a `Buffer`, a `Uint8ClampedArray`;
     * it is accepted structurally and copied into a plain `Uint8Array`.
     * Wider element sizes (a PEM mis-decode into `Uint16Array`), `DataView`,
     * and non-views raise {@link FetchConfigError} at createClient, never a
     * per-connection error.
     *
     * CLIENT-LEVEL ONLY by design: a per-request override would need its own
     * connection-pool key, so there is deliberately no per-request option —
     * create a second client instead.
     */
    readonly trustAnchors?: readonly Uint8Array[];
    /**
     * Certificate-verification policy for every TLS connection this client
     * dials: a {@link TlsPolicy} — the slice of `@browsercore/tls`'s
     * `TlsOptions` that package documents as caller policy — resolved ONCE at
     * createClient and threaded onto every handshake (direct and proxied; TLS
     * always terminates at the origin): `certificateVerification`
     * (`"none"`, `"chrome"`, `"custom"`), the `certificatePolicy` sub-policy
     * of the `"custom"` mode, and the raw-DER `trustAnchors` field.
     *
     * An ABSENT `certificateVerification` resolves to `"chrome"` — Chrome-style
     * verification over trust anchors — and fetch passes the mode EXPLICITLY to
     * the TLS layer, so its behaviour never depends on how tls resolves an
     * absent mode. Trust-anchor resolution, when a connection verifies:
     * either `tls.certificatePolicy.trustAnchors` or `tls.trustAnchors` (the
     * caller's explicit store — setting both is a conflict tls rejects with
     * its typed `TlsOptionsError`), else the client-level `trustAnchors`
     * option, else the runtime's own root store
     * (`platform.trust.rootStore`, resolved lazily, at most once per client)
     * — so the default (and an explicit `"chrome"`) works out of the box
     * against Node's bundled Mozilla store. Threading anchors through both
     * fetch-owned keys is not an error: the order above holds and the more
     * specific surface wins; the client-level option stays unthreaded
     * whenever the `tls` surface carries anchors of its own. An explicitly
     * EMPTY `tls.certificatePolicy.trustAnchors` array counts as "no anchors
     * given" and the next source applies. A verifying mode with neither an
     * anchor option nor the platform capability raises
     * {@link FetchConfigError} here, before any I/O; so does
     * `certificateVerification: "none"` carrying anchors beside it (through
     * `tls.trustAnchors` or the client-level option) — "none" skips every
     * certificate check, and tls rejects the same combination at
     * `connectTls` entry. A `null` `tls` or a `null` `certificatePolicy`
     * (a JS caller) behaves exactly like an absent option. Every anchor
     * source is validated + copied + frozen exactly like `trustAnchors`
     * above, and the `certificatePolicy` object itself is handed on as a
     * frozen copy.
     *
     * The policy is restricted to the certificate surface: a key outside it —
     * in particular a fingerprint-owning one (`profile`, cipher suites,
     * extension order, key shares, signature algorithms, ALPN, `serverName`)
     * — raises {@link FetchConfigError} at createClient instead of being
     * silently dropped: those fields stay owned by the browser profile.
     *
     * CLIENT-LEVEL ONLY by design: a per-request override would need its own
     * connection-pool key, so there is deliberately no per-request option —
     * create a second client instead.
     */
    readonly tls?: TlsPolicy;
    /**
     * Opt-in HTTP/2 preface-PING connection check — the `prefacePing` option
     * of `connectHttp2` (present in @browsercore/http2 since 0.2.16),
     * threaded verbatim onto every h2 connection this client establishes.
     * Chromium's MaybeSendPrefacePing: before the connection writes a
     * request's HEADERS frame (or a non-empty DATA frame), if no frame has
     * been READ for `idleMs` it first writes a PING and continues
     * immediately — the ACK is not awaited; if nothing is then read for
     * `hungMs`, the connection is torn down and every in-flight request
     * rejects with `Http2PingTimeoutError` (Chromium's ERR_HTTP2_PING_FAILED).
     * A connection the server has silently closed is therefore discovered
     * before a request is written to it, matching the connection-health
     * check browsers run on idle reuse.
     *
     * Absent/undefined → OFF, the default (zero wire change); `{}` → ON with
     * both thresholds at their http2 defaults (10 000 ms each — Chromium's
     * kDefaultConnectionAtRiskOfLossSeconds / kHungIntervalSeconds). Only
     * HTTP/2 connections are affected; HTTP/1.1 has no equivalent frame.
     *
     * CLIENT-LEVEL ONLY by design: a per-request override would need its own
     * connection-pool key, so there is deliberately no per-request option —
     * create a second client instead.
     */
    readonly prefacePing?: PrefacePingOptions;
    /**
     * Test seam: override how the transport for an origin is established.
     * When provided, this is called instead of opening a real TCP transport +
     * TLS handshake. It must return a {@link Transport} that speaks the bytes
     * the HTTP layer expects on the *server* side of the connection (i.e.
     * already past any TLS the production path would have applied).
     */
    readonly transportFactory?: (host: string, port: number) => Promise<Transport> | Transport;
}

/** Public interface of an established fetch client. */
export interface FetchClient {
    /** Opaque id for logging / correlation. */
    readonly id: FetchRequestId;
    /**
     * Dispatch a request. Returns a {@link FetchResponse} on success.
     * Throws {@link FetchTimeoutError}, {@link RedirectError},
     * {@link ProtocolError}, or the base {@link FetchError} on failure.
     */
    fetch(input: string, options?: FetchOptions): Promise<FetchResponse>;
    /**
     * Close all pooled connections. Cookie jars are left untouched: a jar is
     * either the caller's object or, when the client created it, unreferenced
     * after close and collected normally.
     */
    close(): Promise<void>;
}

/** Resolve the effective profile id from options + client defaults. */
function resolveProfileId(options: FetchOptions | undefined, defaults: FetchClientOptions | undefined): ProfileId | undefined {
    return options?.profile ?? defaults?.profile;
}

/** Resolve the effective cookie jar from options + client defaults. */
function resolveCookieJar(options: FetchOptions | undefined, defaults: FetchClientOptions | undefined): CookieJar | undefined {
    return options?.cookieJar ?? defaults?.cookieJar;
}

/**
 * Resolve the effective proxy from options + client defaults.
 *
 * A per-request proxy REPLACES the client default when present; when absent
 * (or explicitly `undefined`), the client default applies — the same
 * precedence every other default follows.
 */
function resolveProxy(options: FetchOptions | undefined, defaults: FetchClientOptions | undefined): ProxyConfig | undefined {
    return options?.proxy ?? defaults?.proxy;
}

/** Resolve the effective timeout from options + client defaults. */
function resolveTimeout(options: FetchOptions | undefined, defaults: FetchClientOptions | undefined): number {
    return options?.timeoutMs ?? defaults?.timeoutMs ?? DEFAULT_TIMEOUT_MS;
}

/**
 * Reject a body on GET or HEAD before any I/O.
 *
 * The Fetch standard's Request constructor throws a TypeError for it and
 * Chromium refuses to send one ("Request with GET/HEAD method cannot have
 * body."); a server that receives the bytes often answers 400, so writing
 * them would not behave like the impersonated browser. Raised at the request
 * boundary, ahead of URL parsing and long before a dial.
 */
function assertBodyAllowed(input: string, options: FetchOptions | undefined): void {
    if (options?.body === undefined) {
        return;
    }
    const method = options.method ?? "GET";
    if (method === "GET" || method === "HEAD") {
        throw new FetchError(`${method} requests cannot have a body`, {
            url: input,
            details: { method },
        });
    }
}

/**
 * Whether a value is a one-byte-per-element view over bytes — the shape raw
 * DER can honestly arrive in. Structural, NOT `instanceof`: a `Uint8Array`
 * created in another VM realm (a sandboxed bundle, a worker context) fails
 * `instanceof` against this realm's constructor, so a VALID DER anchor would
 * be misrejected. Anything view-shaped but not one byte per element is almost
 * certainly a PEM mis-decode (`Uint16Array`) or the wrong object
 * (`DataView` — no `BYTES_PER_ELEMENT`) and is rejected with the typed error.
 */
function isByteView(value: unknown): value is Uint8Array {
    return ArrayBuffer.isView(value) && (value as ArrayBufferView & { readonly BYTES_PER_ELEMENT?: number }).BYTES_PER_ELEMENT === 1;
}

/**
 * Normalize + validate one anchor source ONCE, at client creation.
 *
 * Absent or empty → `undefined`: "no anchors given" for this source, so the
 * next source in the resolution order applies (the runtime store last, and a
 * verifying mode with no source anywhere raises `FetchConfigError`). Entries
 * are validated defensively at this boundary — options come from callers, and
 * a non-byte-view entry or an empty DER buffer can never build a chain —
 * raising `FetchConfigError` HERE (early, at the misconfiguration's call
 * site) instead of failing one TLS handshake on some later connection. The
 * returned value is a frozen deep copy (each entry copied into THIS realm's
 * plain `Uint8Array`, so a cross-realm input is normalized too): the caller
 * keeps ownership of their array and buffers, and mutating them after
 * createClient must not change what later connections verify.
 */
function resolveTrustAnchors(
    anchors: readonly Uint8Array[] | null | undefined,
    /** Option path the anchors arrived under — names the entry in every error. */
    label = "trustAnchors",
): readonly Uint8Array[] | undefined {
    // `null` (a JS caller) behaves exactly like absent — never a raw TypeError
    // at the boundary.
    if (anchors === undefined || anchors === null || anchors.length === 0) {
        return undefined;
    }
    for (const [index, entry] of anchors.entries()) {
        if (!isByteView(entry)) {
            throw new FetchConfigError(
                `${label}[${index}] must be a Uint8Array of raw DER-encoded certificate bytes`,
                { details: { index } },
            );
        }
        if (entry.length === 0) {
            throw new FetchConfigError(
                `${label}[${index}] is empty — pass raw DER-encoded root certificates (e.g. via @browsercore/tls pemToDer)`,
                { details: { index } },
            );
        }
    }
    return Object.freeze(anchors.map((der) => new Uint8Array(der)));
}

/**
 * The `tls` option keys fetch threads through to `connectTls` — the POLICY
 * surface @browsercore/tls documents for callers (its README "Certificate
 * verification modes"): the verification mode, the sub-policy of the
 * `"chrome"`/`"custom"` modes, and the raw-DER anchor field. Everything else
 * on tls's `TlsOptions` belongs to another owner and is rejected here:
 * fingerprint-owning fields (`profile`, cipher suites, extension order, key
 * shares, signature algorithms, ALPN, `serverName`) stay profile-owned, and
 * `crypto`/`events`/`compression`/`clock`/`transport`/`handshakeTimeoutMs`/
 * `onDebug`/`resumptionTicket` are connection or platform concerns fetch
 * wires itself.
 */
const TLS_POLICY_KEYS: ReadonlySet<string> = new Set([
    "certificateVerification",
    "certificatePolicy",
    "trustAnchors",
]);

/**
 * Every field `CertificatePolicy` declares, in declaration order — the
 * accepted key set @browsercore/tls 0.6.0 validates at `connectTls` entry (its
 * module-private `CERTIFICATE_POLICY_KEYS`, mirrored here; the type is erased,
 * so the list cannot be derived at runtime and is kept identical by hand).
 * fetch validates the same set ONE layer earlier, at `createClient`, so a
 * misspelled sub-policy key fails at the call site instead of being silently
 * dropped while verification falls back to another anchor source (#100).
 */
const CERTIFICATE_POLICY_KEYS: readonly string[] = [
    "trustAnchors",
    "verifyHostname",
    "allowCommonNameFallback",
    "validityToleranceSeconds",
    "allowUntrustedRoot",
    "allowSelfSigned",
    "allowSha1Signatures",
    "minimumRsaKeyBits",
    "enforceNameConstraints",
    "enforceServerAuthEku",
    "enforceCriticalExtensions",
    "requireSct",
    "maxIntermediates",
];

/**
 * Reject a key inside `tls.certificatePolicy` that `CertificatePolicy` does
 * not declare, naming EVERY unknown key plus the valid spellings.
 *
 * A silently dropped key is indistinguishable from a recognized one that
 * happens to have no effect: a typo'd `trustAnchorzzz` would otherwise leave
 * the pinned anchors missing and verification running against an unintended
 * source. Raised at `createClient`, before any I/O.
 */
function assertKnownCertificatePolicyKeys(policy: CertificatePolicy | null | undefined): void {
    if (policy === undefined || policy === null) {
        return;
    }
    const known = new Set(CERTIFICATE_POLICY_KEYS);
    const unknown = Object.keys(policy).filter((key) => !known.has(key));
    if (unknown.length === 0) {
        return;
    }
    throw new FetchConfigError(
        `unknown tls.certificatePolicy ${unknown.length === 1 ? "key" : "keys"} ` +
            `${unknown.map((key) => `"${key}"`).join(", ")}; valid keys: ${CERTIFICATE_POLICY_KEYS.join(", ")}`,
        { details: { keys: unknown } },
    );
}

/**
 * Normalize the anchors INSIDE `tls.certificatePolicy` (the `"custom"` mode's
 * per-policy store) to the same validated + frozen copy the top-level anchor
 * options get, and hand back a FROZEN shallow copy of the policy itself:
 * mutating the caller's policy primitives after `createClient` must not
 * change what later connections verify (the same copy+freeze rule every
 * anchor source gets). A `null` policy (a JS caller) behaves exactly like an
 * absent one. An empty array behaves exactly like an absent one — the
 * documented rule for every fetch anchor option — which rebuilds the policy
 * without the key instead of handing tls an explicit empty store.
 */
function resolveCertificatePolicyAnchors(
    policy: CertificatePolicy | null | undefined,
): CertificatePolicy | undefined {
    if (policy === undefined || policy === null) {
        return undefined;
    }
    if (policy.trustAnchors === undefined) {
        return Object.freeze({ ...policy });
    }
    const policyAnchors = resolveTrustAnchors(policy.trustAnchors, "tls.certificatePolicy.trustAnchors");
    if (policyAnchors === undefined) {
        // Present but empty → absent, never `trustAnchors: undefined`
        // (exactOptionalPropertyTypes) and never an explicit empty store.
        const { trustAnchors: _empty, ...policyWithoutAnchors } = policy;
        return Object.freeze(policyWithoutAnchors);
    }
    return Object.freeze({ ...policy, trustAnchors: policyAnchors });
}

/** The resolved policy plus whether the caller's `tls` surface owns anchors. */
interface ResolvedTlsPolicy {
    /** The policy every dial carries; `certificateVerification` is always set. */
    readonly policy: TlsPolicy;
    /**
     * True when the caller's `tls` object carries anchors of its own (the
     * top-level `trustAnchors` or `certificatePolicy.trustAnchors`), so the
     * client-level option must stay unthreaded.
     */
    readonly surfaceOwnsAnchors: boolean;
}

/**
 * Validate + resolve the `tls` policy option ONCE, at client creation.
 *
 * Returns the resolved {@link ResolvedTlsPolicy}: the policy object the dial
 * layer spreads into the `connectTls` options (the caller's policy VERBATIM —
 * fetch adds no opinion of its own, every field and value survives the trip
 * unchanged) plus whether the caller's `tls` surface owns anchors. Five
 * boundary services are applied at this single choke point:
 * - key validation — a key outside the policy surface (in particular a
 *   fingerprint-owning one) raises {@link FetchConfigError} HERE, at the
 *   misconfiguration's call site, instead of vanishing silently at the dial.
 *   The runtime check catches what the type alone cannot: options arrive from
 *   callers, and any object carrying tls's wider `TlsOptions` shape is
 *   structurally assignable to {@link TlsPolicy}. A `null` policy (a JS
 *   caller) behaves exactly like an absent option.
 * - sub-policy key validation — a key inside `certificatePolicy` that
 *   `CertificatePolicy` does not declare raises {@link FetchConfigError}
 *   HERE too (#100), naming every unknown key; a misspelled field would
 *   otherwise be dropped by the resolver and leave verification anchored to
 *   an unintended source. The accepted list mirrors @browsercore/tls 0.6.0's
 *   own check.
 * - mode defaulting — an ABSENT `certificateVerification` resolves to
 *   `"chrome"` and is passed EXPLICITLY, so fetch's behaviour never depends on
 *   how tls resolves an absent mode.
 * - anchor resolution — every anchor source the caller supplied through the
 *   `tls` object is validated + copied + frozen exactly like the client-level
 *   `trustAnchors` option; a verifying mode with no explicit anchors anywhere
 *   falls back to `rootStore`, read at most once per client (a throwing or
 *   empty store is a {@link FetchConfigError}). With no source at all the same
 *   typed error is raised HERE, before any I/O.
 * - contradiction catch — `certificateVerification: "none"` skips every
 *   certificate check, so carrying anchors beside it (through
 *   `tls.trustAnchors` or the client-level `trustAnchors` option) is a
 *   contradiction tls rejects at `connectTls` entry; fetch raises the same
 *   typed error HERE instead, before any I/O. (A non-empty
 *   `certificatePolicy` beside `"none"` stays tls's own typed option error —
 *   fetch threads it verbatim.)
 *
 * `clientAnchors` is the ALREADY-resolved client-level `trustAnchors`
 * option. It does NOT conflict with `tls.trustAnchors`: both map onto the
 * same `connectTls` key, and the anchor-source order (highest wins) is
 * `tls.certificatePolicy.trustAnchors` / `tls.trustAnchors` (the caller's
 * explicit store — setting both is a conflict tls rejects with its typed
 * `TlsOptionsError`) > the client-level `trustAnchors` option >
 * `platform.trust.rootStore()` — threading anchors through both fetch-owned
 * keys resolves to the more specific one, and `createClient` threads the
 * client-level option only when the whole tls surface carries no anchors of
 * its own.
 */
function resolveTlsPolicy(
    tls: TlsPolicy | null | undefined,
    clientAnchors: readonly Uint8Array[] | undefined,
    rootStore: (() => readonly Uint8Array[]) | undefined,
): ResolvedTlsPolicy {
    const surface = tls ?? undefined;
    if (surface !== undefined) {
        for (const key of Object.keys(surface)) {
            if (!TLS_POLICY_KEYS.has(key)) {
                throw new FetchConfigError(
                    `tls.${key} is not part of the certificate-policy surface — ` +
                        "fingerprint-owning fields (profile, cipher suites, extension order, " +
                        "key shares, signature algorithms, ALPN, serverName) stay owned by the " +
                        "browser profile and cannot be overridden through tls",
                    { details: { key } },
                );
            }
        }
    }
    // The sub-policy's own key set: a misspelled field is rejected HERE, at
    // the misconfiguration's call site, instead of being silently dropped on
    // the way to tls (#100).
    assertKnownCertificatePolicyKeys(surface?.certificatePolicy);
    const trustAnchors = surface === undefined ? undefined : resolveTrustAnchors(surface.trustAnchors, "tls.trustAnchors");
    const certificatePolicy = surface === undefined ? undefined : resolveCertificatePolicyAnchors(surface.certificatePolicy);
    const surfaceOwnsAnchors = certificatePolicy?.trustAnchors !== undefined || trustAnchors !== undefined;
    // Absent mode = Chrome-style verification over anchors (tls's own default),
    // spelled out so fetch's contract does not track tls's default resolution.
    const rawMode = surface?.certificateVerification;

    if (rawMode === "none") {
        if (trustAnchors !== undefined || clientAnchors !== undefined) {
            throw new FetchConfigError(
                'tls.certificateVerification: "none" skips every certificate check — ' +
                    "it cannot run with trust anchors (tls.trustAnchors or the client-level trustAnchors option)",
                { details: { certificateVerification: "none" } },
            );
        }
        return {
            policy: {
                certificateVerification: "none",
                ...(certificatePolicy === undefined ? {} : { certificatePolicy }),
            },
            surfaceOwnsAnchors,
        };
    }

    if (rawMode === undefined || rawMode === "chrome" || rawMode === "custom") {
        const mode = rawMode ?? "chrome";
        let storeAnchors: readonly Uint8Array[] | undefined;
        if (!surfaceOwnsAnchors && clientAnchors === undefined) {
            if (rootStore === undefined) {
                throw new FetchConfigError(
                    `tls.certificateVerification: "${mode}" needs trust anchors — pass ` +
                        "tls.trustAnchors (or the client-level trustAnchors option), or " +
                        "provide platform.trust.rootStore",
                    { details: { certificateVerification: mode } },
                );
            }
            try {
                storeAnchors = resolveTrustAnchors(rootStore(), "platform.trust.rootStore()");
            } catch (err) {
                // A throwing store is a broken trust bundle — a composition
                // problem, surfaced HERE as the typed config error naming the
                // cause (cause kept), never as a raw per-dial error later.
                // Exactly one store call, no I/O.
                const cause = err instanceof Error ? err : new Error(String(err));
                throw new FetchConfigError(
                    `platform.trust.rootStore() threw: ${cause.message} — the runtime trust bundle is broken`,
                    {
                        details: { certificateVerification: mode },
                        cause,
                    },
                );
            }
            if (storeAnchors === undefined) {
                throw new FetchConfigError(
                    "platform.trust.rootStore() returned no certificates — a " +
                        `certificate-verification mode ("${mode}") cannot run against an empty store`,
                    { details: { certificateVerification: mode } },
                );
            }
        }
        return {
            policy: {
                certificateVerification: mode,
                ...(certificatePolicy === undefined ? {} : { certificatePolicy }),
                ...(trustAnchors === undefined ? {} : { trustAnchors }),
                ...(storeAnchors === undefined ? {} : { trustAnchors: storeAnchors }),
            },
            surfaceOwnsAnchors,
        };
    }

    // A mode value outside the union can only arrive from a JS caller; thread
    // it verbatim and let tls raise its typed option error before any I/O.
    return {
        policy: {
            certificateVerification: rawMode,
            ...(certificatePolicy === undefined ? {} : { certificatePolicy }),
            ...(trustAnchors === undefined ? {} : { trustAnchors }),
        },
        surfaceOwnsAnchors,
    };
}

/**
 * Resolve the stale-connection resend opt-in from options + client defaults.
 * A per-request value REPLACES the client default when present (request wins
 * when present); absent on both → enabled, the browser behaviour.
 */
function resolveRetryOnStaleConnection(options: FetchOptions | undefined, defaults: FetchClientOptions | undefined): boolean {
    if (options?.retryOnStaleConnection !== undefined) {
        return options.retryOnStaleConnection;
    }
    if (defaults?.retryOnStaleConnection !== undefined) {
        return defaults.retryOnStaleConnection;
    }
    return DEFAULT_RETRY_ON_STALE_CONNECTION;
}

/** A fallback profile used when no profile id is configured. */
function defaultProfile(): BrowserProfile {
    return {
        id: "default" as ProfileId,
        name: "default",
        version: "0.0.0",
        tls: {
            cipherSuites: [
                "TLS_AES_128_GCM_SHA256",
                "TLS_AES_256_GCM_SHA384",
                "TLS_CHACHA20_POLY1305_SHA256",
            ],
            extensionOrder: [0, 10, 11, 13, 16, 23, 27, 35, 43, 45, 51, 65281],
            supportedVersions: ["TLS 1.3", "TLS 1.2"],
            keyShareGroups: ["x25519", "secp256r1"],
            signatureAlgorithms: [
                "ecdsa_secp256r1_sha256",
                "rsa_pss_rsae_sha256",
                "rsa_pkcs1_sha256",
            ],
            grease: false,
        },
        http2: {
            settings: {
                headerTableSize: 65536,
                enablePush: false,
                maxConcurrentStreams: 100,
                initialWindowSize: 6291456,
                maxFrameSize: 16384,
                maxHeaderListSize: 65536,
            },
            initialWindowSize: 6291456,
            maxFrameSize: 16384,
            headerTableSize: 65536,
            weight: 256,
        },
        http1: {
            defaultHeaders: {},
            headerOrder: [],
            connection: "keep-alive",
            acceptEncoding: "gzip, deflate, br",
        },
    };
}

/**
 * Reorder an assembled request header map into the profile's declared
 * serialization order (#112).
 *
 * Header order is a standard fingerprint signal: real Chrome sends Host first,
 * then Connection, then the sec-ch-ua block; Firefox/Safari send their own
 * sequences. Every name the profile's `http1.headerOrder` lists keeps its
 * place (Host included), then every name the list does NOT name — caller
 * extras, cookies, content-length — appends in its original insertion order.
 * A profile with no declared order keeps the assembly order unchanged.
 */
function orderHeadersPerProfile(
    headers: Map<string, string>,
    profile: BrowserProfile | undefined,
): Map<string, string> {
    const order = profile?.http1.headerOrder;
    if (order === undefined || order.length === 0) {
        return headers;
    }
    const ordered = new Map<string, string>();
    for (const name of order) {
        const value = headers.get(name);
        if (value !== undefined) {
            ordered.set(name, value);
        }
    }
    for (const [name, value] of headers) {
        if (!ordered.has(name)) {
            ordered.set(name, value);
        }
    }
    return ordered;
}

/**
 * Build the request header map from options + profile defaults.
 *
 * This assembly runs before the pooled connection exists, so the negotiated
 * protocol (ALPN result) is not yet known: only defaults that are correct on
 * BOTH wire protocols are applied here (the HTTP/1.1 profile defaults and
 * `accept-encoding`), plus the profile's `Connection` value. The h2-only
 * default headers (`priority: u=0, i` on chrome-140 — headers real browsers
 * never send over HTTP/1.1) are applied later, in {@link dispatchHttp2},
 * exactly like the protocol-specific corrections (stripping `host` and the
 * other connection-specific fields over h2, RFC 9113 §8.2.2).
 *
 * Headers are serialized in the profile's `http1.headerOrder` (#112): the
 * profile's own fields (defaults, generated Host and Connection, the
 * accept-encoding default) in the declared sequence, then everything else.
 */
function buildHeaders(
    url: ParsedUrl,
    opts: FetchOptions | undefined,
    profile: BrowserProfile | undefined,
    compression: CompressionProvider | undefined,
): Map<string, string> {
    const headers = new Map<string, string>();
    if (profile) {
        applyHttp1Profile(headers, profile);
        applyAcceptEncodingDefault(headers, profile, compression);
    }
    if (opts?.headers) {
        for (const [name, value] of Object.entries(opts.headers)) {
            headers.set(name, value);
        }
    }
    if (!headers.has("host")) {
        headers.set(
            "host",
            url.port === defaultPort(url.scheme) ? url.host : `${url.host}:${url.port}`,
        );
    }
    // The profile's Connection value (Chrome/Firefox/Safari all declare
    // keep-alive). An explicit caller header wins, exactly like any default.
    if (profile !== undefined && !headers.has("connection")) {
        headers.set("connection", profile.http1.connection);
    }
    return orderHeadersPerProfile(headers, profile);
}

/** Apply cookie-jar cookies to the request headers. */
function applyCookies(headers: Map<string, string>, jar: CookieJar, url: ParsedUrl): void {
    const cookies = jar.getCookies(cookieUrl(url));
    if (cookies.length === 0) {
        return;
    }
    headers.set("cookie", cookies.map((c) => `${c.name}=${c.value}`).join("; "));
}

/** Store response Set-Cookie values into the jar. */
function storeCookies(jar: CookieJar, response: FetchResponse, url: ParsedUrl): void {
    for (const raw of response.getSetCookie()) {
        try {
            jar.setCookie(raw, cookieUrl(url));
        } catch (err) {
            // Domain-mismatch cookies are silently dropped (RFC 6265 §5.3
            // step 11); anything else re-throws. The cookie jar throws a typed
            // CookieDomainError — match on that instead of parsing the message.
            if (err instanceof CookieDomainError) {
                continue;
            }
            throw err;
        }
    }
}

/**
 * Create a {@link FetchClient} with the given defaults.
 *
 * The client owns a connection pool keyed by origin (host:port) and a cookie
 * jar that persists across requests. Connections are established lazily on
 * first use and reused for subsequent requests to the same origin.
 */
export function createClient(options?: FetchClientOptions): FetchClient {
    const id = createId("fetch") as FetchRequestId;
    const defaultJar: CookieJar = options?.cookieJar ?? createCookieJar();
    // Resolve net/dns/events/crypto/compression: explicit values win, then fall
    // back to platform's adapters. No global singleton — the composition root
    // (browsersmith) builds the Platform and passes it down through options.
    // No fallback for events — the composition root is the sole EventProvider
    // source.
    const resolvedNet = options?.net ?? options?.platform?.network?.tcp;
    const resolvedDns = options?.dns ?? options?.platform?.network?.dns;
    const resolvedEvents = options?.events ?? options?.platform?.events;
    const resolvedCrypto = options?.crypto ?? options?.platform?.crypto?.provider;
    const resolvedCompression = options?.compression ?? options?.platform?.compression;
    // Trust anchors are validated + frozen exactly once, here — every pooled
    // dial (direct or proxied) reuses the same immutable copy, and invalid
    // entries fail at the createClient call site (FetchConfigError).
    const resolvedTrustAnchors = resolveTrustAnchors(options?.trustAnchors);
    // The `tls` policy option is validated + resolved exactly once, here:
    // surface keys checked (fingerprint-owning keys rejected at the
    // misconfiguration's call site), an absent mode defaulted to "chrome" and
    // passed explicitly, anchors validated + copied + frozen, and — only when
    // a verifying mode runs with no anchor source anywhere — the runtime's own
    // root store resolved through the platform trust bundle. The store call is
    // lazy (never reached without a mode that needs anchors) and runs at most
    // once per client; every pooled dial afterwards reuses the same frozen
    // copy.
    const { policy: resolvedTlsPolicy, surfaceOwnsAnchors: tlsSurfaceOwnsAnchors } = resolveTlsPolicy(
        options?.tls,
        resolvedTrustAnchors,
        options?.platform?.trust?.rootStore,
    );
    // The CLIENT resolves time exactly once (audit #6: fetch held the Platform
    // yet ignored platform.time). The proxy dialer's platform deliberately
    // keeps its throwing time getter — the dialer must not touch time; only
    // this resolution and the timers it feeds may.
    const resolvedClock: Clock = options?.clock ?? options?.platform?.time ?? systemClock;
    if (resolvedEvents === undefined) {
        throw new Error(
            "createClient requires an events provider. " +
                "Pass events directly or via platform.events — " +
                "fetch has no fallback EventProvider.",
        );
    }
    // Assemble pool options so absent optionals stay absent (exactOptionalPropertyTypes
    // rejects `{ idleTimeoutMs: undefined }` when the field is `idleTimeoutMs?: number`).
    // `events` is required on PoolOptions, so it is always set here. The
    // clock is always set too — the client resolves it once (above) and the
    // pool's idle-eviction timers arm on the same injected source, so a
    // manual-advance test Clock drives request timeouts AND pool eviction.
    const poolOptions: PoolOptions = { events: resolvedEvents, clock: resolvedClock };
    if (options?.idleTimeoutMs !== undefined) {
        poolOptions.idleTimeoutMs = options.idleTimeoutMs;
    }
    if (resolvedNet !== undefined) {
        poolOptions.net = resolvedNet;
    }
    if (resolvedDns !== undefined) {
        poolOptions.dns = resolvedDns;
    }
    if (resolvedCrypto !== undefined) {
        poolOptions.crypto = resolvedCrypto;
    }
    // Compression is threaded independently of crypto: it is http1's response
    // decompression backend on BOTH dial paths, and the transport-seam path
    // (transportFactory) needs no crypto at all. Gating it on crypto would
    // starve the seam of the provider while the real path — which requires
    // crypto anyway and throws without it — sees the same resolution.
    if (resolvedCompression !== undefined) {
        poolOptions.compression = resolvedCompression;
    }
    // Conditional assignment keeps `trustAnchors` ABSENT (not `undefined`)
    // under exactOptionalPropertyTypes when there is nothing to thread — the
    // pool and the TLS layer then see no client-level anchor key at all.
    // The tls surface owns the top-level anchor slot when it carries anchors
    // of its own (see the anchor-source order above); the client-level option
    // applies only below the whole tls surface — explicit tls anchors beat
    // the client-level default, and fetch never composes both onto the one
    // connectTls key (tls rejects a double anchor store).
    if (resolvedTrustAnchors !== undefined && !tlsSurfaceOwnsAnchors) {
        poolOptions.trustAnchors = resolvedTrustAnchors;
    }
    // Always set: the resolution above defaults an absent mode to an explicit
    // "chrome", so every dial carries a verification mode.
    poolOptions.tls = resolvedTlsPolicy;
    // Conditional assignment keeps `prefacePing` ABSENT (not `undefined`)
    // under exactOptionalPropertyTypes when the option is off — the pool and
    // the http2 layer then see today's shape exactly (check OFF).
    if (options?.prefacePing !== undefined) {
        poolOptions.prefacePing = options.prefacePing;
    }
    if (options?.transportFactory !== undefined) {
        poolOptions.transportFactory = options.transportFactory;
    }
    const pool: ConnectionPool = createPool(
        poolOptions,
        (profileId) => getProfile(profileId),
        defaultProfile(),
    );

    /** Dispatch a single request (no redirect handling). */
    const dispatch = (url: ParsedUrl, opts: FetchOptions | undefined): Promise<FetchResponse> => {
        const profileId = resolveProfileId(opts, options);
        const timeoutMs = resolveTimeout(opts, options);
        const jar = resolveCookieJar(opts, options) ?? defaultJar;
        // The effective proxy keys the pool entry for the whole request
        // lifecycle (acquire/release/teardown must agree on it).
        const proxy = resolveProxy(opts, options);
        const profile = profileId === undefined ? undefined : getProfile(profileId);
        const method = opts?.method ?? "GET";
        // The wire request is built ONCE, before the attempt loop: headers
        // (profile defaults AND the Cookie header) are computed here and the
        // SAME map, method and body bytes feed every attempt. Chromium's
        // resend rebuilds the request from the same data without re-evaluating
        // cookies (ResetConnectionAndRequestForResend) — so does this: a
        // resent request is byte-identical, and Set-Cookie is handled only on
        // the response that is finally returned (storeCookies below).
        const headers = buildHeaders(url, opts, profile, resolvedCompression);
        applyCookies(headers, jar, url);
        const target = originString(url) + requestTarget(url);
        // Request option wins over client default; absent on both → enabled.
        const retryOnStaleConnection = resolveRetryOnStaleConnection(opts, options);
        // Per-request resend budgets (the caps live in retry.ts, named after
        // Chromium's): connection-error resends are self-limiting through the
        // reuse precondition but keep the historical cap; the h2
        // refused-stream class and the 408 rule count their own. Mutable
        // local — the classifier's ResendBudgetsUsed reads it as readonly.
        const budgetsUsed = { connectionErrors: 0, refusedStreams: 0, requestTimeouts: 0 };

        let pooledRef: PooledConnection | undefined;
        let rejectDispatch: ((err: Error) => void) | undefined;
        let settled = false;

        /** Reject the dispatch exactly once, then tear down the connection. */
        const finishWithError = (err: Error): void => {
            if (settled) {
                return;
            }
            settled = true;
            if (pooledRef !== undefined) {
                // Identity-based: the failing request force-closes the
                // connection IT borrowed — never whatever occupies the pool
                // key by the time the error settles.
                pool.teardown(url, proxy, pooledRef);
            }
            rejectDispatch?.(err);
        };

        // Consume the budget the decision names — one switch so adding a
        // budget class in retry.ts fails to compile here until counted.
        const consumeBudget = (budgetClass: ResendBudgetClass): void => {
            switch (budgetClass) {
                case "connection-error":
                    budgetsUsed.connectionErrors += 1;
                    break;
                case "refused-stream":
                    budgetsUsed.refusedStreams += 1;
                    break;
                case "request-timeout-408":
                    budgetsUsed.requestTimeouts += 1;
                    break;
                /* istanbul ignore next: unreachable — the cases above are exhaustive over ResendBudgetClass */
                default:
                    assertNever(budgetClass);
            }
        };

        /**
         * Emit the ONE documented resend event (see RequestResendEvent):
         * fetch has no logger — the injected EventProvider is the only
         * observability surface, so every resend is exactly one frozen event.
         */
        const emitResend = (
            decision: { readonly budgetClass: ResendBudgetClass; readonly reason: ResendRetryReason },
            attempt: number,
            protocol: WireProtocol,
            reused: boolean,
            responseStarted: boolean,
            error?: Error,
        ): void => {
            const event: RequestResendEvent = Object.freeze({
                attempt,
                budgetClass: decision.budgetClass,
                reason: decision.reason,
                protocol,
                connectionReused: reused,
                responseStarted,
                method,
                host: url.host,
                path: requestTarget(url),
                // The chain array is frozen too — the event is fully immutable,
                // not just shallow-frozen.
                errorKinds: Object.freeze(error === undefined ? [] : errorKindChain(error)),
            });
            resolvedEvents.emit(REQUEST_RESEND_EVENT, event);
        };

        /**
         * Prepare the next attempt after a resend decision (the bookkeeping
         * Chromium's ResetConnectionAndRequestForResend does): tear the failed
         * connection down — the dead transport is never written to again, the
         * next take goes through pool.getConnection — consume the budget the
         * decision names, and emit the resend event. Returns false when the
         * abort signal fired between attempts (an aborted request is never
         * resent; the dispatch is already settled with AbortError) — the loop
         * must stop.
         */
        const beginResend = (
            decision: { readonly budgetClass: ResendBudgetClass; readonly reason: ResendRetryReason },
            attempt: number,
            protocol: WireProtocol,
            reused: boolean,
            responseStarted: boolean,
            error?: Error,
        ): boolean => {
            if (pooledRef !== undefined) {
                // Identity-based: tear down the attempt's OWN connection (see
                // finishWithError). No pooledRef → the take itself failed and
                // there is nothing to tear down; the key's current occupant —
                // if any — belongs to another request.
                pool.teardown(url, proxy, pooledRef);
            }
            pooledRef = undefined;
            consumeBudget(decision.budgetClass);
            emitResend(decision, attempt, protocol, reused, responseStarted, error);
            if (opts?.signal?.aborted === true) {
                finishWithError(new AbortError("request aborted", { url: target }));
                return false;
            }
            return true;
        };

        // The current attempt's in-flight dial, if it is still establishing
        // (#111). `pooledRef` is assigned only after `pool.getConnection`
        // resolves, so the timeout/abort paths must hold this handle to tear
        // down a pending TLS handshake instead of leaving its socket running.
        let activeDialAbort: AbortController | undefined;
        const onAbort = (): void => {
            activeDialAbort?.abort();
            finishWithError(new AbortError("request aborted", { url: target }));
        };
        opts?.signal?.addEventListener("abort", onAbort, { once: true });

        return new Promise<FetchResponse>((resolve, reject) => {
            rejectDispatch = reject;
            if (opts?.signal?.aborted === true) {
                opts.signal.removeEventListener("abort", onAbort);
                finishWithError(new AbortError("request aborted", { url: target }));
                return;
            }
            void (async (): Promise<void> => {
                let attemptNumber = 0;
                try {
                    for (;;) {
                        attemptNumber += 1;
                        // timeoutMs is PER ATTEMPT: the timer arms here and the
                        // next loop iteration re-arms it after a resend, so a
                        // resent request gets a fresh full window (it never
                        // inherits the failed attempt's remaining budget).
                        // Arms on the resolved Clock (audit #6) — never a bare
                        // setTimeout — so a manual-advance test Clock fires it
                        // at an exact virtual instant.
                        const dialAbort = new AbortController();
                        activeDialAbort = dialAbort;
                        const attemptTimer: TimerHandle = resolvedClock.setTimeout(timeoutMs, () => {
                            // A dial still in flight is destroyed here, on the
                            // timeout path itself (#111): it is not in the pool
                            // and `pooledRef` does not exist yet.
                            dialAbort.abort();
                            finishWithError(new FetchTimeoutError(timeoutMs, { url: target, requestId: id }));
                        });
                        // Flipped the moment a response is received — the
                        // "no response received" half of Chromium's
                        // ShouldResendRequest predicate (HasReceivedResponse(),
                        // which counts an interim 1xx: after a 1xx the
                        // transaction's response_.headers is non-null and a
                        // later death must surface). http1 flips it through the
                        // onInformationalResponse hook (each interim 1xx),
                        // http2 through the onResponseHeaders hook (response
                        // HEADERS decoded, incl. a 1xx).
                        let responseStarted = false;
                        try {                            // Sequential by necessity: attempt N+1 starts only
                            // after attempt N's outcome is classified (the
                            // resend rule is inherently serial — Chromium's
                            // STATE_CREATE_STREAM loop is too).
                            // eslint-disable-next-line no-await-in-loop
                            const pooled = await pool.getConnection(url, profileId, proxy, dialAbort.signal);
                            if (settled) {
                                pool.release(url, proxy, pooled);
                                return;
                            }
                            pooledRef = pooled;
                            let response: FetchResponse;
                            switch (pooled.protocol) {
                                case "http1": {
                                    // Thread the profile's header-casing mode through to
                                    // the HTTP/1.1 serializer so impersonated browsers
                                    // emit Title-Cased field names on the wire.
                                    const headerCasing =
                                        profile === undefined
                                            ? undefined
                                            : profileHttp1Config(profile).headerCasing;
                                    // The one awaited request of THIS attempt —
                                    // sequential by necessity (see above).
                                    // eslint-disable-next-line no-await-in-loop
                                    response = await dispatchHttp1(
                                        pooled.conn,
                                        url,
                                        method,
                                        headers,
                                        opts?.body,
                                        resolvedCompression,
                                        headerCasing,
                                        // The response-started marker for the
                                        // resend predicate: each interim (1xx)
                                        // response counts as "response
                                        // received" (dispatch.ts doc).
                                        () => {
                                            responseStarted = true;
                                        },
                                    );
                                    break;
                                }
                                case "http2":
                                    // The one awaited request of THIS attempt —
                                    // sequential by necessity (see above).
                                    // eslint-disable-next-line no-await-in-loop
                                    response = await dispatchHttp2(
                                        pooled.conn,
                                        url,
                                        method,
                                        headers,
                                        opts?.body,
                                        resolvedCompression,
                                        // The profile whose h2-only default
                                        // headers THIS dispatch applies —
                                        // they never reach the h1 wire
                                        // (dispatch.ts doc). Undefined for a
                                        // profile-less client.
                                        profile,
                                        // The response-started marker for the
                                        // resend predicate (dispatch.ts doc).
                                        () => {
                                            responseStarted = true;
                                        },
                                    );
                                    break;
                                /* istanbul ignore next: unreachable — pooled.protocol is "http1" | "http2" */
                                default:
                                    assertNever(pooled);
                            }
                            // The attempt RESOLVED with a response. Classify it
                            // — only the 408 rule (a response WAS received, so
                            // only that explicit rule may resend past this
                            // point) can send it back through the loop; every
                            // other status resolves the dispatch.
                            const resolvedDecision = classifyResend({
                                optedIn: retryOnStaleConnection,
                                outcome: {
                                    protocol: pooled.protocol,
                                    reused: pooled.reused,
                                    responseStarted: true,
                                    error: undefined,
                                    statusCode: response.status,
                                },
                                budgetsUsed,
                            });
                            // Only the 408 rule may resend a RESOLVED response
                            // past this point (every other status resolves).
                            // Split into two flat ifs so the abort stop and
                            // the loop continue each stay at one nesting level
                            // (max-depth) — the flag keeps both reads in sync.
                            const resolvedResend = resolvedDecision.action === "resend" ? resolvedDecision : undefined;
                            if (resolvedResend !== undefined && !beginResend(resolvedResend, attemptNumber, pooled.protocol, pooled.reused, true)) {
                                // Aborted between attempts — the dispatch is
                                // already settled with AbortError.
                                return;
                            }
                            if (resolvedResend !== undefined) {
                                continue;
                            }
                            storeCookies(jar, response, url);
                            // Unreachable: once dispatch resolves, this continuation runs
                            // as a single microtask through storeCookies + the check +
                            // resolve, so a timeout/abort (macrotask) cannot interleave
                            // and flip `settled` before we reach here.
                            /* istanbul ignore if */
                            if (settled) {
                                return;
                            }
                            settled = true;
                            pool.release(url, proxy, pooled);
                            resolve(response);
                            return;
                        } catch (rawError) {
                            // A timeout or abort settled the OUTER promise via
                            // finishWithError without rejecting this attempt,
                            // so anything arriving here is a real attempt
                            // failure. pooledRef is undefined here only when
                            // the take itself failed (a fresh dial never got a
                            // connection to name) — those are establishment
                            // errors (DNS/connect/proxy) and never resent.
                            if (settled) {
                                return;
                            }
                            const failedProtocol: WireProtocol = pooledRef?.protocol ?? "http1";
                            const failedReused: boolean = pooledRef?.reused ?? false;
                            const error = rawError instanceof Error ? rawError : new Error(String(rawError));
                            // Classify the RAW error — the typed http1/http2
                            // classes — before ensureFetchError can wrap it.
                            const decision = classifyResend({
                                optedIn: retryOnStaleConnection,
                                outcome: {
                                    protocol: failedProtocol,
                                    reused: failedReused,
                                    responseStarted,
                                    error,
                                    statusCode: undefined,
                                },
                                budgetsUsed,
                            });
                            if (decision.action !== "resend") {
                                finishWithError(ensureFetchError(rawError, { url: target }));
                                return;
                            }
                            const proceed = beginResend(decision, attemptNumber, failedProtocol, failedReused, responseStarted, error);
                            if (!proceed) {
                                return;
                            }
                            continue;
                        } finally {
                            resolvedClock.clearTimeout(attemptTimer);
                        }
                    }
                } finally {
                    opts?.signal?.removeEventListener("abort", onAbort);
                }
            })();
        });
    };

    /** Follow redirects for a response, returning the final response. */
    const followRedirects = async (
        initialUrl: ParsedUrl,
        response: FetchResponse,
        opts: FetchOptions | undefined,
        redirectCount: number,
    ): Promise<FetchResponse> => {
        const policy = resolveRedirectPolicy(opts, options?.redirectPolicy);
        switch (policy.kind) {
            case "manual":
                return response;
            case "error":
                if (isRedirectStatus(response.status)) {
                    const location = response.headers["location"];
                    throw new RedirectError(
                        `redirect encountered with policy=error: ${response.status}`,
                        location === undefined ? undefined : { location },
                    );
                }
                return response;
            case "follow": {
                if (!isRedirectStatus(response.status)) {
                    return response;
                }
                if (redirectCount >= policy.maxRedirects) {
                    const location = response.headers["location"];
                    throw new RedirectError(
                        `redirect limit exceeded (${policy.maxRedirects})`,
                        location === undefined ? { redirectCount } : { location, redirectCount },
                    );
                }
                const location = response.headers["location"];
                if (location === undefined) {
                    return response;
                }
                const nextUrl = resolveRedirectUrl(initialUrl, location);
                // Redirect method rewrite (Fetch standard, HTTP-redirect
                // fetch; Chromium's ComputeMethodForRedirect): a 301 or 302
                // rewrites POST to a bodyless GET, a 303 rewrites every method
                // except GET/HEAD, and 307/308 preserve both method and body.
                let nextOpts: FetchOptions | undefined = opts;
                const prevMethod = opts?.method ?? "GET";
                const rewritesToGet =
                    (response.status === 303 && !METHODS_PRESERVED_ON_303.has(prevMethod)) ||
                    ((response.status === 301 || response.status === 302) && prevMethod === "POST");
                if (opts && rewritesToGet) {
                    const { body: _body, ...rest } = opts;
                    nextOpts = { ...rest, method: "GET" };
                }
                const nextResponse = await dispatch(nextUrl, nextOpts);
                return followRedirects(nextUrl, nextResponse, nextOpts, redirectCount + 1);
            }
            /* istanbul ignore next: unreachable — policy.kind is "manual" | "error" | "follow" */
            default:
                return assertNever(policy);
        }
    };

    return {
        id,
        async fetch(input: string, opts?: FetchOptions): Promise<FetchResponse> {
            assertBodyAllowed(input, opts);
            const url = parseUrl(input);
            const response = await dispatch(url, opts);
            return followRedirects(url, response, opts, 0);
        },
        async close(): Promise<void> {
            // The jar is either the caller's object or one this client created
            // and nothing references afterwards; clearing it would mutate state
            // the caller may still be using (#110).
            await pool.drain();
        },
    };
}
