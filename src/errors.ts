/**
 * Typed errors for @browsercore/fetch.
 *
 * Errors are part of the API — every failure mode is an explicit type so callers
 * can match on `kind` instead of parsing messages. Lower-level errors (TLS,
 * transport) are wrapped via `cause`.
 *
 * Mirrors the @browsercore/transport error pattern: a base class carrying
 * `kind`/`details`/`cause`, a subclass per failure domain, and an
 * `ensureFetchError` wrapper for narrowing caught values.
 */

import { ProxyError } from "@browsercore/proxy";
import type { FetchRequestId } from "./types.js";

/** Arbitrary structured detail carried alongside a fetch error message. */
export type FetchErrorDetails = Record<string, unknown>;

/** Base class for every fetch error. */
export class FetchError extends Error {
    public readonly kind: string;
    public readonly details: FetchErrorDetails;
    /** The request id (when available) for correlation. */
    public readonly requestId: FetchRequestId | undefined;
    /** The URL the request targeted (when available). */
    public readonly url: string | undefined;
    /** `Error | undefined` (not `?`) so assignment is valid under exactOptionalPropertyTypes. */
    public override readonly cause: Error | undefined;

    constructor(
        message: string,
        options?: {
            requestId?: FetchRequestId;
            url?: string;
            details?: FetchErrorDetails;
            cause?: Error;
        },
    ) {
        super(message, options?.cause ? { cause: options.cause } : undefined);
        this.name = new.target.name;
        this.kind = "FetchError";
        this.requestId = options?.requestId;
        this.url = options?.url;
        this.details = options?.details ?? {};
        this.cause = options?.cause;
    }
}

/**
 * The client's own configuration is invalid — raised at `createClient`,
 * before any request is issued.
 *
 * Trust-anchor entries (the client-level `trustAnchors` option and the `tls`
 * anchor fields) validate eagerly at this boundary: a non-`Uint8Array` entry
 * or an empty DER buffer can never build a chain, so failing at construction
 * surfaces the misconfiguration at the call site instead of on some later TLS
 * handshake. A verifying mode with no anchor source anywhere raises here too,
 * before any I/O.
 */
export class FetchConfigError extends FetchError {
    public override readonly kind = "FetchConfigError" as const;

    constructor(
        message: string,
        options?: {
            details?: FetchErrorDetails;
            cause?: Error;
            url?: string;
            requestId?: FetchRequestId;
        },
    ) {
        super(message, options);
        this.name = "FetchConfigError";
    }
}

/** The request exceeded the configured timeout before completing. */
export class FetchTimeoutError extends FetchError {
    public override readonly kind = "FetchTimeoutError" as const;
    public readonly timeoutMs: number;

    constructor(timeoutMs: number, options?: { cause?: Error; url?: string; requestId?: FetchRequestId }) {
        super(`Request timed out after ${timeoutMs}ms`, options);
        this.name = "FetchTimeoutError";
        this.timeoutMs = timeoutMs;
    }
}

/** A redirect loop or redirect-limit violation was detected. */
export class RedirectError extends FetchError {
    public override readonly kind = "RedirectError" as const;
    public readonly location: string | undefined;
    public readonly redirectCount: number;

    constructor(
        message: string,
        options?: {
            location?: string;
            redirectCount?: number;
            cause?: Error;
            url?: string;
            requestId?: FetchRequestId;
        },
    ) {
        super(message, options);
        this.name = "RedirectError";
        this.location = options?.location;
        this.redirectCount = options?.redirectCount ?? 0;
    }
}

/** ALPN negotiation failed or the server rejected the offered protocols. */
export class ProtocolError extends FetchError {
    public override readonly kind = "ProtocolError" as const;
    /** Protocols offered via ALPN, e.g. ["h2", "http/1.1"]. */
    public readonly offeredProtocols: ReadonlyArray<string>;
    /** Protocol the server selected (if any). */
    public readonly selectedProtocol: string | undefined;

    constructor(
        message: string,
        options?: {
            offeredProtocols?: ReadonlyArray<string>;
            selectedProtocol?: string;
            cause?: Error;
            url?: string;
            requestId?: FetchRequestId;
        },
    ) {
        super(message, options);
        this.name = "ProtocolError";
        this.offeredProtocols = options?.offeredProtocols ?? [];
        this.selectedProtocol = options?.selectedProtocol;
    }
}

/** The request was aborted via an AbortSignal before it could complete. */
export class AbortError extends FetchError {
    public override readonly kind = "AbortError" as const;
    constructor(message: string, options?: { url?: string; requestId?: FetchRequestId }) {
        super(message, { ...options, details: { reason: "aborted" } });
        this.name = "AbortError";
    }
}

/**
 * A proxy tunnel failed while establishing the connection.
 *
 * Wraps the typed error hierarchy of `@browsercore/proxy` at the dial
 * boundary so callers match on fetch's own classes while the original
 * `kind` survives on {@link FetchProxyError.proxyKind} — no need to import
 * the proxy package to distinguish auth failures from tunnel refusals.
 * The original error is preserved as `cause` for full details.
 */
export class FetchProxyError extends FetchError {
    public override readonly kind = "FetchProxyError" as const;
    /**
     * Kind of the wrapped proxy error — one of `"ProxyError"`,
     * `"ProxyAuthError"`, `"ProxyTunnelError"`, `"ProxyHandshakeError"`,
     * `"ProxyConfigError"` — preserved verbatim for matching.
     */
    public readonly proxyKind: string;

    constructor(
        message: string,
        options: {
            proxyKind: string;
            details?: FetchErrorDetails;
            cause?: Error;
            url?: string;
            requestId?: FetchRequestId;
        },
    ) {
        super(message, options);
        this.name = "FetchProxyError";
        this.proxyKind = options.proxyKind;
    }
}

/**
 * Wrap a `@browsercore/proxy` error into the fetch hierarchy; anything else
 * passes through unchanged.
 *
 * Called at the proxied-dial boundary: a `ProxyError` (or subclass) becomes a
 * {@link FetchProxyError} carrying the original `kind`/`details` and the
 * original error as `cause`; non-proxy errors are returned as-is so the
 * generic {@link ensureFetchError} path handles them.
 */
export function wrapProxyError(e: unknown, options?: { url?: string }): unknown {
    if (e instanceof ProxyError) {
        return new FetchProxyError(e.message, {
            proxyKind: e.kind,
            details: e.details,
            cause: e,
            ...(options?.url === undefined ? {} : { url: options.url }),
        });
    }
    return e;
}

/**
 * Narrow a caught value to a typed {@link FetchError}, or wrap it as one.
 *
 * Use at the boundary where an unknown rejection must be surfaced to the
 * caller: `catch (e) { throw ensureFetchError(e, { url }) }`. A value already
 * typed is returned unchanged; anything else is wrapped with `cause`.
 */
export function ensureFetchError(
    e: unknown,
    options?: { url?: string; requestId?: FetchRequestId },
): FetchError {
    if (e instanceof FetchError) {
        return e;
    }
    if (e instanceof Error) {
        return new FetchError(e.message, { ...options, cause: e });
    }
    return new FetchError(typeof e === "string" ? e : "unknown fetch error", options);
}
