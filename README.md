# @browsercore/fetch

[![npm version](https://img.shields.io/npm/v/@browsercore/fetch)](https://www.npmjs.com/package/@browsercore/fetch)
[![CI](https://img.shields.io/github/actions/workflow/status/jverneuer/browsercore-fetch/ci.yml?label=ci)](https://github.com/jverneuer/browsercore-fetch/actions/workflows/ci.yml)

A developer-facing high-level HTTP API. Composes every lower-level package
(transport, tls, http1, http2, profiles, cookies) into a single `fetch()` surface
with browser-accurate TLS + HTTP fingerprints.

## Install

```sh
npm install @browsercore/fetch
```

Most users want **[browsersmith](https://www.npmjs.com/package/browsersmith)** instead. It's the composition root that ships a ready-made Node Platform, profiles, and cookie jar. Install fetch directly when you bring your own `Platform`: custom transports, embedded runtimes, tests.

## Responsibility

URL parsing, connection reuse, profile loading, redirect policy, cookie
integration, and automatic protocol selection (h2 vs h1.1 via ALPN). Near the
top of the dependency stack: only the composition roots (`browsersmith`,
`@browsercore/crawlee`) and the `@browsercore/testing`/`http3`/`devtools`
packages sit above this one.

## IP-literal hosts

An IP-literal URL (`http://127.0.0.1:8080/`, `https://[::1]:8443/`) is
dialled like Chrome dials it:

- **No DNS in both connect strategies** (`"chrome"` (the default) and
  the opt-in `"happy-eyeballs-v3"`; the guarantee lives in
  `@browsercore/transport`, so every strategy inherits it). The WHATWG URL
  parser's hostname (bracketed IPv6 forms keep their brackets) reaches the
  dial layer, which recognizes the literal and connects directly. The
  injected resolver is never consulted, at any point in the connection's
  lifetime (no alternate-family lookup on the slow mark either). IPv4
  dotted-quad, bare and bracketed IPv6, and the IPv4-mapped textual form all
  dial by literal; anything else resolves through `platform.network.dns` as
  before. (The URL parser itself has already normalized the exotic IPv4
  spellings, `http://0x7f.1/` and `http://2130706433/`, to dotted decimal,
  and rejects IPv6 zone ids.)
- **Host / `:authority` keep the brackets** (`[::1]:8443`; a default-port
  URL sends `Host: [::1]`).
- **Certificate identity:** the leaf's `iPAddress` SAN entries are matched
  byte-exactly for an IP-literal host in every verifying mode (the default
  hostname check included; see `@browsercore/tls`), per family: IPv4
  against 4 octets, IPv6 against 16, and the IPv4-mapped textual form is a
  16-octet comparison that never folds to 4; the CommonName and wildcards
  never match an IP.
- **TLS SNI:** the ClientHello carries no `server_name` extension for a
  literal host (RFC 6066 §3; Chrome's own behavior).
- Redirects and proxies behave the same: a literal `Location` target dials
  directly, and a literal target through an HTTP CONNECT or SOCKS5 proxy is
  forwarded to the proxy as the literal.

## Runtime dependencies via Platform

fetch has no runtime bindings of its own. Every capability it needs at
runtime (events, TCP, DNS, crypto, compression, time) is injected through a
single [`Platform`](https://github.com/jverneuer/browsercore-contracts) object
that `browsersmith` (the composition root) assembles and passes down:

```ts
import { fetch } from "@browsercore/fetch";
import { createPlatform } from "browsersmith";

// browsersmith builds the Platform; fetch consumes it. No global singletons,
// no fallback providers: fetch throws if a required capability is missing.
const platform = createPlatform();
const response = await fetch("https://example.com", { profile: "chrome-140" }, platform);
```

`createClient` resolves each capability from `platform`, falling back to an
explicit individual option when one is provided (useful to override a single
adapter):

| Capability | Platform field | Individual fallback |
| --- | --- | --- |
| events | `platform.events` | `options.events` |
| TCP | `platform.network.tcp` | `options.net` |
| DNS | `platform.network.dns` | `options.dns` |
| crypto | `platform.crypto.provider` | `options.crypto` |
| compression | `platform.compression` | `options.compression` |
| time | `platform.time` | `options.clock` |

`events` is mandatory and has no fallback; fetch never creates its own provider.

## Time: platform.time is honored

Every timer fetch arms runs on the canonical `Clock` from
`@browsercore/contracts`, resolved once per client as
`options.clock ?? platform.time ?? systemClock`:

- the **whole-request timeout** (`timeoutMs`, default 30 000) that backs
  `FetchTimeoutError`, and
- the **pool idle-eviction timers** (`idleTimeoutMs`, default 30 000).

`systemClock` (exported) delegates to the platform globals (`Date.now()`,
`performance.now()`, `setTimeout`/`clearTimeout`). For deterministic testing,
inject a manual-advance `Clock` via
`options.clock` (or `platform.time`): both timeout kinds then fire at exact
virtual instants with zero real timers. See `tests/deterministic-clock.test.ts`.

```ts
import { createClient, type Clock } from "@browsercore/fetch";

const manual: Clock = { /* now, monotonic, sleep, setTimeout, clearTimeout */ };
const client = createClient({ clock: manual, timeoutMs: 500 });
```

## Public API

```ts
import { fetch, createClient, FetchTimeoutError } from "@browsercore/fetch";

// One-shot convenience fetch (creates + closes a default client).
// Requires a Platform (see "Runtime dependencies via Platform" above).
const response = await fetch("https://example.com", { profile: "chrome-140" }, platform);
console.log(response.status, await response.text());

// Reusable client for connection pooling + defaults:
const client = createClient({ profile: "chrome-140", platform });
try {
    const r1 = await client.fetch("https://example.com");
    const r2 = await client.fetch("https://example.com/api", { method: "POST" });
} finally {
    await client.close();
}
```

### Connection pooling

Connections are pooled per origin (host:port) and reused across requests. An
HTTP/1.1 connection is EXCLUSIVE while a request is in flight: a concurrent
request to the same origin opens another connection rather than sharing the
socket, so a response is never paired with the wrong request (Chromium does
not pipeline HTTP/1.1; its concurrency comes from connections). HTTP/2
sessions multiplex streams and stay shared. A connection unused for
`idleTimeoutMs` (default 30 000, `0` disables) is closed and evicted.
Connections the SERVER closes while pooled (LB idle timeouts, GOAWAY, FINs)
are evicted the moment the transport reports the close, and the evicted
connection is closed with them. Dropping the entry alone would leave the
connection pinned by the event bus even though the pool can no longer reach
it. A request that would otherwise take an already-dead connection redials
transparently within the same request. Client-initiated closes
(`client.close()`) and idle eviction are unaffected.

`close()` also aborts dials still in flight. A TCP/TLS establishment that has
not resolved yet is tracked by the pool separately from its stored entries:
the request's own timeout destroys the socket of the dial it started, and
`drain()` tears down every dial still pending — including a dial aborted
while its DNS/connect is still pending, whose socket is destroyed as soon as
it appears. A slow or silent TLS peer therefore cannot leak a client socket
for the life of the process.

Timeout and abort handling acts on the connection the failing request actually
used, never on the pool key: a request that force-closes its connection cannot
touch a different connection that a concurrent request established for the
same origin in the meantime (such a connection is handed to its caller without
being pooled and is closed when the caller returns it).

### Cookie jars

A client sends and stores cookies through a `CookieJar`. Pass one with
`createClient({ cookieJar })` or per request with
`client.fetch(url, { cookieJar })`, or let the client create its own.
`close()` releases the connection pool and leaves every jar — the caller's or
the client-created one — untouched, so a session stored in a caller-supplied jar
survives the client that filled it. The one-shot `fetch()` closes its internal
client the same way and does not clear the jar either.

### Redirects

`follow` (the default) follows 301, 302, 303, 307 and 308 up to
`maxRedirects`; `manual` returns the 3xx response; `error` raises
`RedirectError`. Per the Fetch standard, a 301 or 302 rewrites a POST to a
bodyless GET, a 303 rewrites every method except GET and HEAD the same way,
and 307/308 preserve the method and body.

### Request bodies

A body on a GET or HEAD request is rejected with a typed `FetchError` before
any I/O, matching the Fetch standard and Chromium's refusal to send one.

### Errors

Every failure is a typed `FetchError` subclass carrying `kind` for matching,
plus `details` and `cause`, and — where the failing site knows them — `url`
and `requestId`. `FetchTimeoutError` also carries `timeoutMs`; `RedirectError`
carries `location` and the number of redirects followed (`redirectCount`);
`ProtocolError` carries the ALPN `offeredProtocols` and `selectedProtocol`.

An ALPN rejection is a `ProtocolError`: when the server answers the
ClientHello with the fatal `no_application_protocol` alert, fetch raises it
with the offered list (`["h2", "http/1.1"]`) and `selectedProtocol`
undefined, and keeps the typed TLS handshake error — its structured
`receivedAlert` included — on `cause`. Any other handshake alert (a
`decode_error`, for example) is not an ALPN failure and surfaces as the base
`FetchError`. A misspelled key inside `tls.certificatePolicy` raises
`FetchConfigError` at `createClient`, naming every unknown key.

### Resending on a stale connection

A request that fails on a REUSED keep-alive connection before ANY response
headers is transparently resent on a fresh connection, with byte-identical
bytes. This is the browser's specified behaviour. Chromium 140.0.7339.100,
`net/http/http_network_transaction.cc`:

```cpp
bool HttpNetworkTransaction::ShouldResendRequest() const {
  bool connection_is_proven = stream_->IsConnectionReused();
  bool has_received_headers = GetResponseHeaders() != nullptr;
  // NOTE: we resend a request only if we reused a keep-alive connection.
  // This automatically prevents an infinite resend loop because we'll run
  // out of the cached keep-alive connections eventually.
  return connection_is_proven && !has_received_headers;
}
```

The rule, in plain words:

- **When**: the request ran on a pooled connection the pool had handed out
  before (a "reused" connection: the pool reports this per take, mirroring
  Chromium's `IsConnectionReused()`), nothing was received (no final response
  headers and no informational 1xx), and the failure is a connection failure:
  HTTP/1.1's `ConnectionClosedError` (transport closed with no or partial
  headers, write on a dead connection, request refused on an already-closed
  connection), or on HTTP/2 a graceful GOAWAY (`NO_ERROR`), RST_STREAM with
  `REFUSED_STREAM`, the preface-ping failure, or the session's transport/TLS
  death. "Nothing received" is observed per protocol through a hook: HTTP/1.1's
  `onInformationalResponse` fires for each interim 1xx (a `100 Continue` or
  `103 Early Hints`) drained before the final response, HTTP/2's
  `onResponseHeaders` fires when a response HEADERS block is decoded, and
  after either has fired, Chromium's `HasReceivedResponse()` is true (a 1xx
  resets `response_.headers` non-null, http_network_transaction.cc ≈1676), so
  a death after it SURFACES instead of resending.
- **Any method**: POST/PUT/DELETE resend exactly like GET (Chromium's
  `ResetConnectionAndRequestForResend` rebuilds the request from the same data
  without re-evaluating cookies). The wire request is built once per request,
  headers including the Cookie header and body bytes, and the SAME bytes are
  sent on the fresh connection. Set-Cookie is handled only on the response
  that is finally returned. A failure on a FRESH connection, or after response
  headers (HTTP/1.1's `ResponseTruncatedError`), always surfaces.
- **Budgets** (per request): connection-error resends cap at
  `MAX_RESENDS_ON_CONNECTION_ERRORS = 50` (Chromium's historical
  `kMaxRetryAttemptsOnConnectionErrors`; in practice self-limiting, because a
  resent request lands on a fresh connection, which is never "reused"). The
  HTTP/2 refused-stream class (graceful GOAWAY, `REFUSED_STREAM`, ping
  failure (Chromium's `ERR_HTTP2_SERVER_REFUSED_STREAM` /
  `ERR_HTTP2_PING_FAILED`, retried with NO reuse precondition) caps at
  `MAX_RESENDS_REFUSED_STREAM = 2` (Chromium's `kMaxRetryAttempts`). Non-graceful
  GOAWAY (any other code), `RST_STREAM` with any other code, frame/HPACK
  failures, timeouts and aborts are never resent.
- **408**: a 408 response on a REUSED HTTP/1.1 connection triggers exactly one
  resend (the connection is closed first); on a fresh connection or on HTTP/2
  the 408 is returned to the caller (Chromium: "retry the request for HTTP/1.1
  but not HTTP/2 or QUIC because those multiplex requests and have no need for
  408").
- **Timeout is per attempt**: `timeoutMs` applies to each attempt; a resent
  request gets a fresh full window. The abort signal is honoured between
  attempts; an aborted request is never resent. An aborted request rejects
  with a `FetchError` carrying `kind: "AbortError"` (the class itself is
  internal; match on `kind`).
- **Redirects are unaffected**: the resend happens inside the per-hop
  dispatch, before redirect handling sees anything.
- **Opt-out**: `retryOnStaleConnection: false`, on the client
  (`FetchClientOptions`) or per request (`FetchOptions`, request wins when
  present). `false` disables resending: every failure surfaces, one dial per
  request.
- **Observability**: every resend emits exactly one frozen
  `requestResend` event on the injected EventProvider
  (`RequestResendEvent`: attempt number, budget class, reason, protocol,
  whether the connection was reused, whether response headers had started,
  method, host, path, and the error's kind/name chain). Fetch has no logger;
  there is no console output anywhere.

### HTTP/1.1 over TLS

Both ALPN outcomes on an `https:` origin are fully supported. The TLS
connection is adapted to the `Transport` surface by an adapter that delivers
every decrypted record exactly once, in order, through whichever consumption
path the protocol layer uses: HTTP/1.1 (push-driven, it listens for `data`
events) receives records through the adapter's pump; HTTP/2 (pull-driven)
continues to read records on demand.

When the TLS stream terminates, the adapter emits `error` at most once and
then exactly one `close` (mirroring a TCP socket's error-then-close ending).
This holds even for a SILENT TLS death (the underlying read fails without the
TLS connection reporting anything): the adapter synthesizes the closing
`close` itself, so an in-flight HTTP/1.1 request rejects promptly instead of
hanging and `data` consumers observe the end of the stream. Pending `read()`
callers reject as well. The pool participates: an https entry is checked for
liveness on its TLS adapter at handout, and a TLS stream that dies while the
connection sits idle evicts the entry, so the next request dials fresh and is
never written to a dead stream.

### HTTP/1.1 header order

Request headers go out in the active profile's `http1.headerOrder`: the
profile's own fields — its default headers, the generated `Host`, the
`Connection` value, the accept-encoding default — in exactly the declared
sequence, with `Host` wherever the profile places it. Every header the list
does not name (caller extras, cookies, `content-length`) appends after them.
The profile's `http1.connection` value (`keep-alive` on the shipped Chrome,
Firefox and Safari profiles) is sent as the `Connection` header.

HTTP/1.1 only. The HTTP/2 dispatcher derives its regular-header order from the
same list minus `host`/`connection`; connection-specific fields (`connection`,
`proxy-connection`, `keep-alive`, `transfer-encoding`, `upgrade`) are stripped
on the h2 wire per RFC 9113 §8.2.2, field names are lowercased, and `host` is
folded into `:authority`.

### Proxied requests

Every request (or a whole client, via `FetchClientOptions.proxy`) can be
tunneled through an HTTP CONNECT or SOCKS5/5h proxy via `@browsercore/proxy`.
Proxied connections are pooled per origin+proxy pair, so different proxies never
share a connection. Proxy failures surface as `FetchProxyError` with the
wrapped `kind` preserved on `proxyKind`.

```ts
const client = createClient({
    platform,
    proxy: { scheme: "socks5h", host: "127.0.0.1", port: 1080 }, // client default
});
// Per-request proxy replaces the client default:
const r = await client.fetch("https://example.com", {
    proxy: { scheme: "http", host: "127.0.0.1", port: 8080 },
});
```

### Certificate verification (Chrome-style by default)

Every TLS connection the client makes, direct or proxied (TLS always
terminates at the origin, never at the proxy), builds the server's certificate
chain to trust anchors and validates it according to the @browsercore/tls
certificate-validation rules, in addition to the hostname check. The DEFAULT
mode is `"chrome"` (Chrome 140's policy): an absent
`tls.certificateVerification` resolves to it, and fetch passes the mode
explicitly so its behaviour does not depend on how tls resolves an absent
mode. The exact checks and their current limitations live in the
certificate-validation notes of the @browsercore/tls README; the one
limitation stable across this whole stack is that there is NO revocation
checking (no CRL, no OCSP) anywhere.

- **Where anchors come from.** Either `tls.certificatePolicy.trustAnchors` or
  `tls.trustAnchors` (the caller's explicit store; setting both is a conflict
  tls rejects with its typed `TlsOptionsError`), else the client-level
  `FetchClientOptions.trustAnchors` option, else the runtime root store
  `platform.trust.rootStore()`. The store is read lazily, only for a
  verifying mode with no anchors anywhere, and at most once per client.
- **No anchor source anywhere** raises `FetchConfigError` at `createClient`,
  before any I/O. A throwing or empty `rootStore()` raises the same typed
  error there.
- **Modes.** `"chrome"` (the default) pins Chrome's policy over the anchors.
  `"custom"` is the caller's own PKI: the same engine with every sub-policy
  overridable through `certificatePolicy`. `"none"` skips every certificate
  check, so it carries no sub-policy: a non-empty `certificatePolicy` beside
  it is forwarded to tls and rejected there with its typed `TlsOptionsError`.
- **Ways to accept an untrusted chain.** Pass the issuing CA as anchors (the
  client-level `trustAnchors` option or `tls.trustAnchors`); or use
  `certificateVerification: "custom"` with the leniency flags tls documents
  (`allowUntrustedRoot`, `allowSelfSigned`, `validityToleranceSeconds`, ...)
  for a private PKI; or set `certificateVerification: "none"` when
  verification is not wanted at all.
- **Anchors are copied + frozen at `createClient`**: mutating the caller's
  array or buffers afterwards never changes what later connections verify.
- **Validation is eager**: each entry must be a non-empty byte view (a
  `Uint8Array`; any one-byte-per-element view, e.g. a `Buffer` or a
  cross-realm `Uint8Array`, is accepted) of raw DER bytes; violations raise
  `FetchConfigError` at `createClient`, never a per-connection error.
- **Failure surfacing**: a failed verification raises the existing
  `FetchError` with the underlying TLS error intact on `cause`.
- **Client-level only**: a per-request override would need its own
  connection-pool key, so there is deliberately no per-request option;
  create a second client instead.

Obtain raw DER roots from a PEM with the tls package's `pemToDer`:

```ts
import { createClient } from "@browsercore/fetch";
import { pemToDer } from "@browsercore/tls";

const client = createClient({
    platform,
    trustAnchors: [pemToDer(rootPem), pemToDer(privateCaPem)],
});
```

### TLS policy (`tls`)

`FetchClientOptions.tls` carries the certificate-verification POLICY of
`@browsercore/tls` onto every TLS connection the client dials, direct and
proxied (TLS always terminates at the origin, never at the proxy), with
`TlsPolicy` being exactly the slice of tls's `TlsOptions` that package
documents as caller policy: `certificateVerification`
(`"none"` / `"chrome"` / `"custom"`), the `certificatePolicy` sub-policy of
the `"custom"` mode, and the raw-DER `trustAnchors` field. Fetch resolves the
object ONCE at `createClient`: an absent mode becomes an explicit
`"chrome"`, anchors are validated + copied + frozen, and a verifying mode
with no anchor source anywhere falls back to the runtime root store or raises
`FetchConfigError`. Then fetch threads the resolved policy onto every handshake.
The README of @browsercore/tls ("Certificate verification modes") owns the
per-mode semantics and the sub-policy flags.

```ts
const client = createClient({
    platform,
    tls: { certificateVerification: "chrome" },
});
```

- **Anchor resolution order.** When a connection verifies, the anchors are, in
  order: `tls.certificatePolicy.trustAnchors` / `tls.trustAnchors` (the
  caller's explicit store), then the client-level `trustAnchors` option, then
  the runtime's own root store `platform.trust.rootStore()`, resolved
  lazily (only when a mode actually needs it), at most once per client, and
  validated + copied + frozen exactly like the `trustAnchors` option. The
  default and an explicit `"chrome"` therefore both work out of the box
  against the runtime's bundled root store.
- **Every anchor source is validated eagerly**: each entry must be a non-empty
  byte view of raw DER bytes; violations raise `FetchConfigError` at
  `createClient`, never a per-connection error. An explicitly EMPTY
  `tls.certificatePolicy.trustAnchors` array counts as "no anchors given",
  and fetch then applies the next source in the order above (tls's own rule for a
  raw `connectTls` call differs there: empty anchors in `"custom"` mode raise
  its typed option error). Anchors carried through BOTH fetch-owned keys
  (`trustAnchors` and `tls.trustAnchors`; they thread onto the same
  `connectTls` field) are not an error either: the order above holds and the
  more specific surface wins. A `null` `tls` or a `null`
  `tls.certificatePolicy` (a JS caller) behaves exactly like an absent option.
- **Sub-policy keys are validated too.** A key inside
  `tls.certificatePolicy` that `CertificatePolicy` does not declare (a typo'd
  `trustAnchorzzz`, `minimumRsaKeyBit`, …) raises `FetchConfigError` at
  `createClient`, naming every unknown key, before any I/O. The accepted list
  mirrors `@browsercore/tls` 0.6.0's own check, so a misspelled anchor key can
  never silently fall back to another anchor source. Known fields carrying bad
  values stay tls's typed option errors.
- **Conflicting combinations WITHIN the tls surface** (e.g. `tls.trustAnchors`
  together with `tls.certificatePolicy.trustAnchors`) are threaded verbatim
  and rejected by tls itself with its typed option error before any I/O.
- **Verifying modes need an anchor source**: `"chrome"`/`"custom"` (explicit or
  the default) with no explicit anchors and no `platform.trust.rootStore`
  capability (or an empty runtime store) raise `FetchConfigError` at
  `createClient`, before any I/O.
- **`"none"` refuses anchors**: `certificateVerification: "none"` skips every
  certificate check, so carrying anchors beside it, through
  `tls.trustAnchors` or the client-level `trustAnchors` option, raises
  `FetchConfigError` at `createClient` (tls rejects the same combination at
  `connectTls` entry; fetch catches the misconfiguration at its call site).
- **No fingerprint overrides.** `TlsPolicy` carries the certificate surface
  only. Every fingerprint-owning field, the browser profile and the
  ClientHello it controls (cipher suites, extension order, key shares,
  signature algorithms) plus ALPN and the SNI server name, stays
  profile-owned; a key outside the policy surface inside the `tls` object
  raises `FetchConfigError` at `createClient` naming the key. Likewise
  `crypto`/`events`/`compression`/`clock` (platform adapters fetch wires
  itself) and per-connection knobs (`transport`, `handshakeTimeoutMs`,
  `onDebug`, `resumptionTicket`) are rejected there: the option is a policy
  dial, not a second `connectTls` surface.
- **Survives redirects, resends and proxies**: the resolved policy is
  client-level state: every fresh dial (a redirect, a stale-connection
  resend, a CONNECT tunnel) carries the same options and the same frozen
  anchor copy.
- **Client-level only**: a per-request override would need its own
  connection-pool key, so there is deliberately no per-request option;
  create a second client instead.

### HTTP/2 preface PING connection check (opt-in)

`FetchClientOptions.prefacePing` enables the HTTP/2 preface-PING connection
check on every HTTP/2 connection the client establishes, the same check
Chromium runs (`MaybeSendPrefacePing`, net/spdy/spdy_session.cc): before the
connection writes a request's HEADERS frame or a non-empty DATA frame, if no
frame has been READ for `idleMs` it first writes a PING (stream 0, opaque data
= a per-connection counter) and continues immediately; the ACK is not waited
for. If nothing is then read for `hungMs`, the connection is torn down and
every in-flight request rejects with `Http2PingTimeoutError` (Chromium's
`ERR_HTTP2_PING_FAILED`). Any inbound frame (SETTINGS, PING ACK, DATA,
WINDOW_UPDATE, …) counts as read activity; writes never count.

Without the check, a connection the server has silently closed is only
discovered when a request fails on it; with the check, that is discovered at
reuse time: the frame sequence a real browser sends before reusing an idle
connection.

```ts
const client = createClient({
    platform,
    // Both thresholds at once, or just one (the other keeps its default):
    prefacePing: { idleMs: 10_000, hungMs: 10_000 },
});
```

- **Default is OFF**: absent or `undefined` → no PING is ever written, the
  wire behavior is unchanged. `{}` enables the check with both thresholds at
  10 000 ms (Chromium's
  `kDefaultConnectionAtRiskOfLossSeconds` / `kHungIntervalSeconds`).
- **HTTP/2 only**: HTTP/1.1 has no equivalent frame; the option is ignored on
  h1 connections.
- **Errors**: invalid values (negative or non-finite `idleMs`/`hungMs`) fail
  the connection with `InvalidOptionError` before any HTTP/2 byte is written
  (the TLS handshake below the h2 layer has already run at that point); the
  hung-check failure surfaces as `Http2PingTimeoutError`.
- **Client-level only**: a per-request override would need its own
  connection-pool key, so there is deliberately no per-request option;
  create a second client instead.

### HTTP/2 fingerprint vectors from the profile

On every HTTP/2 connection, fetch seeds the connection preface and the request
HEADERS frames from the active browser profile:

- **HEADERS priority block**: a profile that declares `http2.headersPriority`
  (the profiles package documents which profiles declare one) sends that block
  on EVERY request HEADERS frame: the PRIORITY flag and the 5-byte priority
  block before the header block fragment. For the Chrome profile
  `{ exclusive: true, streamDependency: 0, weight: 0xff }`, i.e. the on-wire
  bytes `80 00 00 00 ff`. The PRIORITY flag rides on every request HEADERS
  alongside END_HEADERS; END_STREAM does not: a bodyless GET sends flags
  `0x25` (END_STREAM | END_HEADERS | PRIORITY), a request with a body `0x24`.
  Profiles that do not declare a block send HEADERS
  without the PRIORITY flag and without any block, and a client without a
  profile does the same; fetch never invents a block the profile does not
  declare.
- **Request header order**: the profile's `http1.headerOrder` (minus `host`
  and `connection`, which have no place on an h2 request) orders the regular
  headers of every request HEADERS frame; headers the list does not name
  (chrome-140's h2-only `priority`, cookies, caller-supplied extras) append
  after it. Real Chrome's h2 request ends `… accept-encoding, accept-language,
  priority` (chrome-136 capture).
- **h2-only default headers**: a profile that declares
  `http2.http2DefaultHeaders` (again: the profiles package is the source of
  truth for which headers each browser declares) has those headers applied as
  defaults on every HTTP/2 request. They are h2-only. Real browsers do not
  send them over HTTP/1.1, and neither does fetch: they are applied in the h2
  dispatcher, never on an HTTP/1.1 wire. An explicit header on the request
  wins; the profile default never overwrites or duplicates it.

### TLS ClientHello vectors from the profile

`profileToTlsConfig` translates the active profile's `tls` object into the
`@browsercore/tls` `ClientHelloConfig`: cipher suites, key-share groups,
advertised supported groups (`keyShareAdvertisedGroups`), signature algorithms,
supported versions, extension order, the GREASE flag, the server name and the
ALPN list. Two further fields exist for the Chrome 158 profile, and both are
forwarded.

- **`tls.opaqueExtensions`** is forwarded as `ClientHelloConfig.opaqueExtensions`
  with each body decoded from the profile's lowercase hex into a `Uint8Array`;
  the TLS builder emits every entry at the position its `type` has in
  `extensionOrder`. An odd-length or non-hex body raises `FetchError`
  (`invalid opaque extension body in profile: <value>`, offending value in
  `details`), like every other profile-string boundary check. Enforced by the
  `profileToTlsConfig` rows in `tests/profile.test.ts`
  ("forwards tls.opaqueExtensions (hex → bytes) and
  tls.greaseSignatureAlgorithms (chrome-158)", the odd-length / uppercase /
  non-hex / empty-body rows) and by the loopback wire tap
  `tests/chrome158-clienthello-wire.test.ts`
  ("carries trust_anchors (0xca34) with exactly the profile's 186-byte body"),
  which reads extension type `0xca34` and all 186 bytes off the wire.
- **`tls.greaseSignatureAlgorithms`** is forwarded verbatim; when true, the
  ClientHello's `signature_algorithms` leads with a per-connection GREASE value
  (RFC 8701 §2) drawn independently of the other GREASE slots. The same wire
  tap ("heads signature_algorithms with a GREASE value, then 0904 0905 0906,
  then the profile's schemes") observes `GREASE, 0904, 0905, 0906` followed by
  the profile's eleven schemes; the `chrome-140` row of that file observes
  neither the GREASE head nor extension `0xca34`, and
  `tests/profile.test.ts` pins the complete `chrome-140` config object so no
  other field moved.
- **Version requirement**: `chrome-158` needs `@browsercore/profiles` ≥ 0.2.10
  and `@browsercore/tls` ≥ 0.6.4 (floors `^0.2.10` / `^0.6.4` in
  `package.json`) — the profiles release defines the id and the two fields, the
  tls release defines the two config fields and the `mldsa44/65/87` scheme
  names. With an older `@browsercore/tls` the request fails at the fetch
  boundary with `FetchError: invalid signature algorithm in profile: mldsa44`
  (the allow-list rule enforced by `tests/profile.test.ts`,
  "rejects an invalid signature algorithm with FetchError").
- **`accept-encoding` zstd gap**: `chrome-158`'s browser-true list is
  `gzip, deflate, br, zstd`, but `@browsercore/compression` 0.2.4 decodes
  gzip/deflate/br only, so fetch advertises `gzip, deflate, br` rather than a
  token it could not decompress (jverneuer/browsercore-compression#33 tracks
  zstd); `tests/profile.test.ts` pins the filtered value
  ("chrome-158's browser-true list goes out as 'gzip, deflate, br' (zstd gap)").

## Types

| Export | Kind | Purpose |
| --- | --- | --- |
| `fetch()` | function | Top-level convenience, creates a default client |
| `createClient()` | function | Build a reusable client with defaults |
| `FetchClient` | interface | Reusable client (fetch + close) |
| `FetchClientOptions` | interface | Client defaults (cookie jar, profile, timeout, proxy, trustAnchors, tls, prefacePing, Platform) |
| `TlsPolicy` | type alias | The certificate-verification option surface threaded through `FetchClientOptions.tls`, a pick of `@browsercore/tls`'s `TlsOptions`: `certificateVerification`, `certificatePolicy`, `trustAnchors` |
| `PrefacePingOptions` | type re-export | `prefacePing` option shape (`idleMs` / `hungMs`), canonical home `@browsercore/http2` |
| `FetchOptions` | interface | Per-request options (method, headers, body, profile, signal, …) |
| `FetchResponse` | interface | Response (status, headers, body()/json()/text(), clone(), getHeaderValues(), getSetCookie()) |
| `FetchRequestId` | branded type | `string & { __brand: "FetchRequestId" }`, opaque id for logging / correlation (client id, `FetchError.requestId`) |
| `ParsedUrl` | interface | Parsed + validated URL the client dispatches against (scheme/host/port/path/query/fragment) |
| `FetchMethod` | type union | `GET \| POST \| PUT \| PATCH \| DELETE \| HEAD \| OPTIONS` |
| `RedirectPolicy` | discriminated union | `{ kind: "follow" } \| { kind: "manual" } \| { kind: "error" }` |
| `FetchError` | class | Base typed error (kind/details/cause) |
| `FetchConfigError` | class | Invalid client configuration (a bad `trustAnchors` entry, an unknown `tls.certificatePolicy` key), raised at `createClient` |
| `FetchTimeoutError` | class | Request exceeded timeout; carries `timeoutMs`, `url`, `requestId` |
| `RedirectError` | class | Redirect loop / limit exceeded; carries `location` and the followed `redirectCount` |
| `ProtocolError` | class | ALPN negotiation failure |
| `FetchProxyError` | class | Proxy tunnel failure (wrapped proxy `kind` on `proxyKind`) |
| `ProxyConfig` / `ProxyScheme` | type re-export | Proxy endpoint shape, canonical home `@browsercore/contracts` |
| `ProfileId` | type re-export | Browser profile id, canonical home `@browsercore/contracts` |
| `Clock` / `TimerHandle` | type re-export | Injected time source, canonical home `@browsercore/contracts` |
| `systemClock` | const | Default `Clock` over the platform globals |
| `REQUEST_RESEND_EVENT` | const | Event bus name (`"requestResend"`) of the one event emitted per stale-connection resend |
| `RequestResendEventName` | type | `typeof REQUEST_RESEND_EVENT`, the event name for typed subscribe surfaces |
| `RequestResendEvent` | interface | Frozen resend event payload (attempt, budget class, reason, protocol, reuse/response-started flags, method/host/path, error kind chain) |
| `ResendDecision` / `ResendRetryReason` / `ResendReturnReason` / `ResendBudgetClass` | type union | The pure classifier's outcome vocabulary (src/retry.ts) |
| `ResendAttemptOutcome` / `ResendBudgetsUsed` / `ResendClassificationInput` | interface | Classifier inputs |
| `WireProtocol` | type union | `"http1" \| "http2"`, the wire protocol of a pooled connection / resend event |
| `MAX_RESENDS_ON_CONNECTION_ERRORS` / `MAX_RESENDS_REFUSED_STREAM` / `MAX_RESENDS_ON_REQUEST_TIMEOUT` | const | Per-request resend budgets: 50 / 2 / 1 (Chromium's caps) |
| `assertNever` | function | Exhaustiveness helper, call in the `default` branch of a switch over a union (`default: assertNever(x)`) |

The option types speak canonical `@browsercore/contracts` types
(`ProxyConfig`, `ProfileId`, `Clock`, `Transport`, `CryptoProvider`);
`@browsercore/proxy` and `@browsercore/profiles` re-export the same canonical
types, so imports from either name keep compiling. One deliberate exception:
`CookieJar` comes from `@browsercore/cookies`. contracts' `CookieJar`
declaration (`setCookie(url, cookie)`) differs from the jar cookies implements
(`setCookie(raw, url)`), so the two are not interchangeable; the seam is pinned
by drift alarms in the cookies test suite.

## Dependency graph

```
@browsercore/fetch
  ├─ @browsercore/http2  @browsercore/http1  @browsercore/proxy
  ├─ @browsercore/tls  @browsercore/transport
  │     └─ @browsercore/crypto
  └─ @browsercore/cookies  @browsercore/profiles  @browsercore/compression  @browsercore/contracts
```

The dependency edges only point down: no package listed under
`@browsercore/fetch` imports it back. None of them imports a Node builtin
either: the entire closure is runtime-agnostic (`node:net`, `node:crypto`,
`node:dns`, `node:events` implementations are injected through the Platform;
only the composition root imports them).

## Contributing

Contributions are welcome: bug reports, reproductions, docs and code alike. Start with [CONTRIBUTING.md](CONTRIBUTING.md); the full guide lives in the [browsersmith repo](https://github.com/jverneuer/browsersmith/blob/main/CONTRIBUTING.md). For a first contribution, check the [`good first issue`](https://github.com/jverneuer/browsercore-fetch/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) label. Security issues: [SECURITY.md](SECURITY.md), never a public issue.

## License

MIT
---

<div align="center">

You scrolled past the entire dependency graph to get here. That earns you a unicorn, and per unicorn statute §1 your day will now be amazing. Congratulations.

</div>
