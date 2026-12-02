import { describe, expect, it, vi } from "vitest";
import { Http2Settings } from "@browsercore/http2";
import type { BrowserProfile, ProfileId } from "@browsercore/profiles";
import {
    ChromeProfiles,
    FirefoxProfiles,
    SafariProfiles,
} from "@browsercore/profiles";
import {
    ALPN_PROTOCOLS,
    applyAcceptEncodingDefault,
    applyHttp1Profile,
    applyHttp2DefaultHeaders,
    profileAcceptEncoding,
    profileHttp1Config,
    profileHttp2Config,
    profileHttp2DefaultHeaders,
    profileHttp2Settings,
    profileToTlsConfig,
} from "../src/profile.js";
import { FetchError } from "../src/errors.js";
import { compression } from "./helpers/test-compression.js";

/**
 * Deeply-writable {@link BrowserProfile} — every `readonly` stripped so tests
 * can forge per-test variants by direct field assignment (`profile.tls.
 * cipherSuites = [...]`). Still assignable to `BrowserProfile` everywhere a
 * real (immutable) profile is expected, so the mutation stays test-local.
 */
type MutableProfile = {
    -readonly [K in keyof BrowserProfile]: BrowserProfile[K] extends object
        ? MutableProfileValue<BrowserProfile[K]>
        : BrowserProfile[K];
};
type MutableProfileValue<T> = T extends readonly (infer U)[]
    ? MutableProfileValue<U>[]
    : T extends object
      ? { -readonly [K in keyof T]: MutableProfileValue<T[K]> }
      : T;

/** Build a minimal valid profile for translation tests. */
function makeProfile(overrides: Partial<MutableProfile> = {}): MutableProfile {
    return {
        id: "default" as ProfileId,
        name: "default",
        version: "1.0.0",
        tls: {
            cipherSuites: ["TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"],
            extensionOrder: [0, 10, 11],
            supportedVersions: ["TLS 1.3"],
            keyShareGroups: ["x25519", "secp256r1"],
            signatureAlgorithms: ["ecdsa_secp256r1_sha256", "rsa_pss_rsae_sha256"],
            grease: false,
        },
        http2: {
            settings: {
                headerTableSize: 4096,
                enablePush: true,
                maxConcurrentStreams: 128,
                initialWindowSize: 65535,
                maxFrameSize: 16384,
                maxHeaderListSize: 8192,
            },
            initialWindowSize: 65535,
            maxFrameSize: 16384,
            headerTableSize: 4096,
            weight: 16,
        },
        http1: {
            defaultHeaders: { "user-agent": "test/1.0", accept: "*/*" },
            headerOrder: ["user-agent", "accept"],
            connection: "keep-alive",
            acceptEncoding: "gzip, deflate, br",
        },
        ...overrides,
    };
}

describe("ALPN_PROTOCOLS", () => {
    it("offers h2 before http/1.1 (h2 preferred)", () => {
        expect(ALPN_PROTOCOLS).toEqual(["h2", "http/1.1"]);
    });
});

describe("profileToTlsConfig", () => {
    it("translates every TLS field and injects the server name + ALPN", () => {
        const cfg = profileToTlsConfig(makeProfile(), "example.com");
        expect(cfg.cipherSuites).toEqual(["TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"]);
        expect(cfg.keyShareGroups).toEqual(["x25519", "secp256r1"]);
        expect(cfg.signatureAlgorithms).toEqual([
            "ecdsa_secp256r1_sha256",
            "rsa_pss_rsae_sha256",
        ]);
        expect(cfg.serverName).toBe("example.com");
        expect(cfg.alpnProtocols).toEqual(["h2", "http/1.1"]);
    });

    it("filters TLS 1.2 from supportedVersions — keeps only TLS 1.3", () => {
        // Real browser profiles advertise TLS 1.2 alongside TLS 1.3 for
        // middlebox compatibility. The TLS layer negotiates TLS 1.3 only,
        // so TLS 1.2 is silently dropped — not rejected.
        const profile = makeProfile();
        profile.tls.supportedVersions = ["TLS 1.3", "TLS 1.2"];
        const cfg = profileToTlsConfig(profile, "h");
        expect(cfg.supportedVersions.map((v) => v.wire)).toEqual([0x0304]);
    });

    it("throws when profile advertises ONLY TLS 1.2 (no TLS 1.3)", () => {
        // A profile with no TLS 1.3 at all is a real mismatch.
        const profile = makeProfile();
        profile.tls.supportedVersions = ["TLS 1.2"];
        expect(() => profileToTlsConfig(profile, "h")).toThrow(FetchError);
        try {
            profileToTlsConfig(profile, "h");
        } catch (err) {
            expect((err as FetchError).message).toContain("no TLS 1.3");
        }
    });

    it("passes when profile advertises only TLS 1.3", () => {
        const profile = makeProfile();
        profile.tls.supportedVersions = ["TLS 1.3"];
        const cfg = profileToTlsConfig(profile, "h");
        expect(cfg.supportedVersions.map((v) => v.wire)).toEqual([0x0304]);
    });

    it("silently filters an unrecognized version string", () => {
        // Unrecognized version strings (not in the recognized set) are
        // silently dropped — only TLS 1.3 is kept.
        const profile = makeProfile();
        profile.tls.supportedVersions = ["TLS 9.9", "TLS 1.3"];
        const cfg = profileToTlsConfig(profile, "h");
        expect(cfg.supportedVersions.map((v) => v.wire)).toEqual([0x0304]);
    });

    it("throws when profile advertises only unrecognized versions (no TLS 1.3)", () => {
        const profile = makeProfile();
        profile.tls.supportedVersions = ["TLS 9.9", "TLS 8.8"];
        expect(() => profileToTlsConfig(profile, "h")).toThrow(FetchError);
        try {
            profileToTlsConfig(profile, "h");
        } catch (err) {
            expect((err as FetchError).message).toContain("no TLS 1.3");
        }
    });

    it("rejects an invalid cipher suite with FetchError", () => {
        const profile = makeProfile();
        profile.tls.cipherSuites = ["TLS_FAKE_SUITE"];
        expect(() => profileToTlsConfig(profile, "h")).toThrow(FetchError);
        try {
            profileToTlsConfig(profile, "h");
        } catch (err) {
            expect((err as FetchError).message).toContain("cipher suite");
            expect((err as FetchError).details["value"]).toBe("TLS_FAKE_SUITE");
        }
    });

    it("rejects an invalid key-share group with FetchError", () => {
        const profile = makeProfile();
        profile.tls.keyShareGroups = ["brainpool"];
        expect(() => profileToTlsConfig(profile, "h")).toThrow(FetchError);
        try {
            profileToTlsConfig(profile, "h");
        } catch (err) {
            expect((err as FetchError).message).toContain("key-share group");
        }
    });

    it("rejects an invalid signature algorithm with FetchError", () => {
        const profile = makeProfile();
        profile.tls.signatureAlgorithms = ["rsa_pss_rsae_sha999"];
        expect(() => profileToTlsConfig(profile, "h")).toThrow(FetchError);
        try {
            profileToTlsConfig(profile, "h");
        } catch (err) {
            expect((err as FetchError).message).toContain("signature algorithm");
        }
    });

    it("translates each profile field independently (a bad cipher does not affect groups)", () => {
        const profile = makeProfile();
        profile.tls.cipherSuites = ["TLS_AES_256_GCM_SHA384"];
        const cfg = profileToTlsConfig(profile, "h");
        expect(cfg.cipherSuites).toEqual(["TLS_AES_256_GCM_SHA384"]);
        expect(cfg.keyShareGroups).toEqual(["x25519", "secp256r1"]);
    });

    it("forwards keyShareAdvertisedGroups as supportedGroups (chrome-140, real profiles 0.2.4)", () => {
        // Chrome advertises secp256r1+secp384r1 in supported_groups while
        // key-sharing only X25519MLKEM768+x25519. Forwarding the superset
        // restores Chrome's advertised groups (JA3 curve segment
        // 23-24-29-4588); before this fix the wire only carried the shared
        // groups (29-4588) — a JA3-visible divergence.
        const cfg = profileToTlsConfig(ChromeProfiles.chrome140, "example.com");
        expect(cfg.supportedGroups).toEqual([
            "X25519MLKEM768",
            "x25519",
            "secp256r1",
            "secp384r1",
        ]);
        // The shared key-share groups remain the strict subset.
        expect(cfg.keyShareGroups).toEqual(["X25519MLKEM768", "x25519"]);
    });

    it("omits supportedGroups when the profile lacks keyShareAdvertisedGroups", () => {
        // Absent → omit → the TLS layer derives supported_groups from the
        // key-share groups (pre-0.2.4 behavior, backwards compatible).
        const cfg = profileToTlsConfig(makeProfile(), "example.com");
        expect(cfg.supportedGroups).toBeUndefined();
    });

    it("omits supportedGroups for shipped profiles that do not declare it (firefox-128, safari-17)", () => {
        expect(profileToTlsConfig(FirefoxProfiles.firefox128, "h").supportedGroups).toBeUndefined();
        expect(profileToTlsConfig(SafariProfiles.safari17, "h").supportedGroups).toBeUndefined();
    });

    it("rejects an invalid advertised group with FetchError (same validation as key shares)", () => {
        const profile = makeProfile();
        profile.tls = {
            ...profile.tls,
            keyShareAdvertisedGroups: ["x25519", "brainpool"],
        };
        expect(() => profileToTlsConfig(profile, "h")).toThrow(FetchError);
        try {
            profileToTlsConfig(profile, "h");
        } catch (err) {
            expect((err as FetchError).message).toContain("key-share group");
        }
    });

    it("forwards tls.opaqueExtensions (hex → bytes) and tls.greaseSignatureAlgorithms (chrome-158)", () => {
        // The two fields @browsercore/profiles 0.2.10 adds for chrome-158 had
        // NO reader here before 0.5.3: the trust_anchors body stayed in the
        // profile and signature_algorithms went out without its GREASE head.
        const cfg = profileToTlsConfig(ChromeProfiles.chrome158, "example.com");
        expect(cfg.greaseSignatureAlgorithms).toBe(true);
        expect(cfg.opaqueExtensions).toHaveLength(1);
        const extension = cfg.opaqueExtensions?.[0];
        // 0xca34 — BoringSSL's provisional trust_anchors extension.
        expect(extension?.type).toBe(0xca34);
        // Decode the PROFILE's hex at the test boundary; the bytes are never
        // pasted a second time. Buffer decodes hex; wrap so vitest compares
        // byte content (a Buffer is not equal to a plain Uint8Array here).
        const hex = ChromeProfiles.chrome158.tls.opaqueExtensions?.[0]?.body ?? "";
        expect(hex).toMatch(/^[0-9a-f]*$/u);
        const expectedBody = new Uint8Array(Buffer.from(hex, "hex"));
        expect(expectedBody).toHaveLength(186);
        expect(extension?.body).toEqual(expectedBody);
        // Round-trip: what fetch handed the TLS layer is exactly the profile's
        // body, byte for byte.
        expect(Buffer.from(extension?.body ?? new Uint8Array()).toString("hex")).toBe(hex);
    });

    it("omits both keys when the profile does not declare them (chrome-140/128/120)", () => {
        // Absent must stay ABSENT — an explicit `undefined` value would still
        // be a key present in the object and would change the config shape the
        // tls builder sees (exactOptionalPropertyTypes at the source).
        const legacy = [
            ChromeProfiles.chrome140,
            ChromeProfiles.chrome128,
            ChromeProfiles.chrome120,
        ];
        expect(legacy.map((profile) => profile.id)).toEqual(["chrome-140", "chrome-128", "chrome-120"]);
        for (const profile of legacy) {
            const cfg = profileToTlsConfig(profile, "example.com");
            expect("opaqueExtensions" in cfg).toBe(false);
            expect("greaseSignatureAlgorithms" in cfg).toBe(false);
            expect(cfg.opaqueExtensions).toBeUndefined();
            expect(cfg.greaseSignatureAlgorithms).toBeUndefined();
        }
    });

    it("pins the complete chrome-140 config object, serverName aside — nothing else moved", () => {
        // The full object as main built it (0.5.2). Adding the two chrome-158
        // forwards must not perturb the profiles that do not declare them.
        const cfg = profileToTlsConfig(ChromeProfiles.chrome140, "example.com") as unknown as Record<
            string,
            unknown
        >;
        delete cfg["serverName"];
        expect(cfg).toEqual({
            cipherSuites: [
                "TLS_GREASE_RESERVED_0",
                "TLS_AES_128_GCM_SHA256",
                "TLS_AES_256_GCM_SHA384",
                "TLS_CHACHA20_POLY1305_SHA256",
                "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
                "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
                "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
                "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
                "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
                "TLS_RSA_WITH_AES_128_GCM_SHA256",
                "TLS_RSA_WITH_AES_256_GCM_SHA384",
                "TLS_RSA_WITH_AES_128_CBC_SHA",
                "TLS_RSA_WITH_AES_256_CBC_SHA",
            ],
            keyShareGroups: ["X25519MLKEM768", "x25519"],
            supportedGroups: ["X25519MLKEM768", "x25519", "secp256r1", "secp384r1"],
            signatureAlgorithms: [
                "ecdsa_secp256r1_sha256",
                "rsa_pss_rsae_sha256",
                "rsa_pkcs1_sha256",
                "ecdsa_secp384r1_sha384",
                "rsa_pss_rsae_sha384",
                "rsa_pkcs1_sha384",
                "rsa_pss_rsae_sha512",
                "rsa_pkcs1_sha512",
            ],
            supportedVersions: [{ name: "TLS 1.3", wire: 0x0304 }],
            extensionOrder: [13, 65037, 17613, 45, 18, 35, 27, 0, 5, 11, 23, 51, 43, 65281, 10, 16],
            grease: true,
            alpnProtocols: ["h2", "http/1.1"],
        });
    });

    it.each([
        ["odd length", "abc"],
        ["uppercase hex digit", "AB"],
        ["non-hex character", "0g"],
    ])("rejects an opaque extension body with %s (FetchError names the value)", (_label, body) => {
        const profile = makeProfile();
        profile.tls = { ...profile.tls, opaqueExtensions: [{ type: 0xca34, body }] };
        expect(() => profileToTlsConfig(profile, "h")).toThrow(FetchError);
        try {
            profileToTlsConfig(profile, "h");
            expect.unreachable("profileToTlsConfig should have thrown");
        } catch (err) {
            expect(err).toBeInstanceOf(FetchError);
            expect((err as FetchError).message).toBe(
                `invalid opaque extension body in profile: ${body}`,
            );
            expect((err as FetchError).details["value"]).toBe(body);
            expect((err as FetchError).details["type"]).toBe(0xca34);
        }
    });

    it("accepts an empty opaque extension body (zero-length Uint8Array)", () => {
        // The profiles rule is ^[0-9a-f]*$ + even length — the empty string is
        // a valid empty body, not an error.
        const profile = makeProfile();
        profile.tls = { ...profile.tls, opaqueExtensions: [{ type: 0xca34, body: "" }] };
        const cfg = profileToTlsConfig(profile, "h");
        expect(cfg.opaqueExtensions).toHaveLength(1);
        expect(cfg.opaqueExtensions?.[0]?.body).toEqual(new Uint8Array(0));
        expect(cfg.opaqueExtensions?.[0]?.body).toHaveLength(0);
    });

    it("forwards greaseSignatureAlgorithms=false explicitly (the key is present, value false)", () => {
        // `undefined` is the ONLY absent signal; a profile that says false gets
        // the key with false, which the tls builder treats identically but the
        // config shape keeps honest.
        const profile = makeProfile();
        profile.tls = { ...profile.tls, greaseSignatureAlgorithms: false };
        const cfg = profileToTlsConfig(profile, "h");
        expect("greaseSignatureAlgorithms" in cfg).toBe(true);
        expect(cfg.greaseSignatureAlgorithms).toBe(false);
    });
});

describe("profileHttp2Settings", () => {
    it("translates every named setting to its wire identifier", () => {
        const wire = profileHttp2Settings(makeProfile());
        expect(wire[Http2Settings.HEADER_TABLE_SIZE]).toBe(4096);
        expect(wire[Http2Settings.MAX_CONCURRENT_STREAMS]).toBe(128);
        expect(wire[Http2Settings.INITIAL_WINDOW_SIZE]).toBe(65535);
        expect(wire[Http2Settings.MAX_FRAME_SIZE]).toBe(16384);
        expect(wire[Http2Settings.MAX_HEADER_LIST_SIZE]).toBe(8192);
    });

    it("coerces enablePush=true to 1", () => {
        const wire = profileHttp2Settings(makeProfile());
        expect(wire[Http2Settings.ENABLE_PUSH]).toBe(1);
    });

    it("coerces enablePush=false to 0", () => {
        const profile = makeProfile();
        profile.http2.settings.enablePush = false;
        const wire = profileHttp2Settings(profile);
        expect(wire[Http2Settings.ENABLE_PUSH]).toBe(0);
    });

    it("omits a setting when the profile leaves it undefined", () => {
        const profile = makeProfile();
        profile.http2.settings = { headerTableSize: 1000 };
        const wire = profileHttp2Settings(profile);
        expect(wire[Http2Settings.HEADER_TABLE_SIZE]).toBe(1000);
        expect(wire[Http2Settings.ENABLE_PUSH]).toBeUndefined();
        expect(wire[Http2Settings.MAX_CONCURRENT_STREAMS]).toBeUndefined();
    });

    it("emits an empty wire map for an empty settings object", () => {
        const profile = makeProfile();
        profile.http2.settings = {};
        expect(profileHttp2Settings(profile)).toEqual({});
    });
});

describe("applyHttp1Profile", () => {
    it("applies default headers that are not already set", () => {
        const headers = new Map<string, string>();
        applyHttp1Profile(headers, makeProfile());
        expect(headers.get("user-agent")).toBe("test/1.0");
        expect(headers.get("accept")).toBe("*/*");
    });

    it("does not overwrite an explicitly-set header", () => {
        const headers = new Map<string, string>([["user-agent", "custom/2.0"]]);
        applyHttp1Profile(headers, makeProfile());
        // Explicit value wins over the profile default.
        expect(headers.get("user-agent")).toBe("custom/2.0");
        expect(headers.get("accept")).toBe("*/*");
    });

    it("is a no-op when the profile has no default headers", () => {
        const profile = makeProfile();
        profile.http1.defaultHeaders = {};
        const headers = new Map<string, string>([["x", "y"]]);
        applyHttp1Profile(headers, profile);
        expect(headers.get("x")).toBe("y");
        expect(headers.size).toBe(1);
    });
});

describe("profileHttp2DefaultHeaders / applyHttp2DefaultHeaders", () => {
    it("returns {} when the profile declares no http2DefaultHeaders", () => {
        expect(profileHttp2DefaultHeaders(makeProfile())).toEqual({});
    });

    it("reads the field from the profile's http2 object", () => {
        const profile = {
            ...makeProfile(),
            http2: {
                ...makeProfile().http2,
                http2DefaultHeaders: { priority: "u=0, i" },
            },
        } as unknown as BrowserProfile;
        expect(profileHttp2DefaultHeaders(profile)).toEqual({ priority: "u=0, i" });
    });

    it("merges http2DefaultHeaders as defaults (absent field → no-op)", () => {
        const headers = new Map<string, string>();
        applyHttp2DefaultHeaders(headers, makeProfile());
        expect(headers.size).toBe(0);
    });

    it("applies the profile's h2 default headers that are not already set", () => {
        const profile = {
            ...makeProfile(),
            http2: {
                ...makeProfile().http2,
                http2DefaultHeaders: { priority: "u=0, i", te: "trailers" },
            },
        } as unknown as BrowserProfile;
        const headers = new Map<string, string>();
        applyHttp2DefaultHeaders(headers, profile);
        expect(headers.get("priority")).toBe("u=0, i");
        expect(headers.get("te")).toBe("trailers");
    });

    it("does not overwrite an explicitly-set header", () => {
        const profile = {
            ...makeProfile(),
            http2: {
                ...makeProfile().http2,
                http2DefaultHeaders: { priority: "u=0, i" },
            },
        } as unknown as BrowserProfile;
        const headers = new Map<string, string>([["priority", "u=4, i"]]);
        applyHttp2DefaultHeaders(headers, profile);
        expect(headers.get("priority")).toBe("u=4, i");
    });
});

describe("profileAcceptEncoding", () => {
    it("passes through the profile list when every token is decodable", () => {
        expect(profileAcceptEncoding(makeProfile())).toBe("gzip, deflate, br");
    });

    it("drops tokens the compression provider cannot decode (zstd, unknown)", () => {
        // Chrome 140's browser-true list is "gzip, deflate, br, zstd"; the
        // platform provider decodes gzip/deflate/br only, so zstd is dropped —
        // advertising it would make compressed responses undecodable.
        const profile = makeProfile();
        profile.http1.acceptEncoding = "gzip, deflate, br, zstd";
        expect(profileAcceptEncoding(profile)).toBe("gzip, deflate, br");
    });

    it("drops unknown tokens and preserves order", () => {
        const profile = makeProfile();
        profile.http1.acceptEncoding = "br, future-codec, gzip";
        expect(profileAcceptEncoding(profile)).toBe("br, gzip");
    });

    it("tolerates surrounding whitespace and case differences", () => {
        // Token case is preserved on the wire; matching against the decodable
        // set is case-insensitive.
        const profile = makeProfile();
        profile.http1.acceptEncoding = " GZIP ,  br ";
        expect(profileAcceptEncoding(profile)).toBe("GZIP, br");
    });

    it("preserves q-parameters on kept tokens", () => {
        const profile = makeProfile();
        profile.http1.acceptEncoding = "gzip;q=0.8, zstd;q=1.0";
        expect(profileAcceptEncoding(profile)).toBe("gzip;q=0.8");
    });

    it("returns an empty string when nothing is decodable", () => {
        const profile = makeProfile();
        profile.http1.acceptEncoding = "zstd, future-codec";
        expect(profileAcceptEncoding(profile)).toBe("");
    });

    it("chrome-158's browser-true list goes out as 'gzip, deflate, br' (zstd gap)", () => {
        // KNOWN GAP, deliberately not touched by 0.5.3: chrome-158 declares
        // "gzip, deflate, br, zstd" but @browsercore/compression 0.2.4 decodes
        // gzip/deflate/br/identity only — no zstd provider. Advertising zstd we
        // cannot decompress would make responses undecodable, so it is dropped
        // (jverneuer/browsercore-compression#33 tracks zstd). Pinned here so
        // the divergence from real Chrome stays visible.
        expect(ChromeProfiles.chrome158.http1.acceptEncoding).toBe("gzip, deflate, br, zstd");
        expect(profileAcceptEncoding(ChromeProfiles.chrome158)).toBe("gzip, deflate, br");
    });
});

describe("applyAcceptEncodingDefault", () => {
    it("sets the filtered profile value when a compression provider is present", () => {
        const profile = makeProfile();
        profile.http1.acceptEncoding = "gzip, deflate, br, zstd";
        const headers = new Map<string, string>();
        applyAcceptEncodingDefault(headers, profile, compression);
        expect(headers.get("accept-encoding")).toBe("gzip, deflate, br");
    });

    it("sets nothing when no compression provider is injected (we cannot decode what we advertise)", () => {
        const headers = new Map<string, string>();
        applyAcceptEncodingDefault(headers, makeProfile(), undefined);
        expect(headers.has("accept-encoding")).toBe(false);
    });

    it("does not overwrite an already-set accept-encoding (caller headers win)", () => {
        const headers = new Map<string, string>([["accept-encoding", "identity"]]);
        applyAcceptEncodingDefault(headers, makeProfile(), compression);
        expect(headers.get("accept-encoding")).toBe("identity");
    });

    it("sets nothing when the intersection is empty", () => {
        const profile = makeProfile();
        profile.http1.acceptEncoding = "zstd";
        const headers = new Map<string, string>();
        applyAcceptEncodingDefault(headers, profile, compression);
        expect(headers.has("accept-encoding")).toBe(false);
    });
});

describe("profileHttp2Config", () => {
    it("returns RFC/browser defaults when the profile omits impersonation fields", () => {
        const config = profileHttp2Config(makeProfile());
        expect(config.settings).toEqual(profileHttp2Settings(makeProfile()));
        expect(config.settingsOrder).toEqual([1, 2, 4, 6]);
        expect(config.grease).toBe(false);
        // Absent stays absent — coercing to 0 emitted a zero-increment
        // connection WINDOW_UPDATE, a PROTOCOL_ERROR at strict h2 peers (#79).
        expect(config.connectionWindowUpdate).toBeUndefined();
        expect(config.pseudoHeaderOrder).toEqual(["method", "authority", "scheme", "path"]);
        expect(config.priorityFrames).toEqual([]);
    });

    it("propagates every explicit impersonation field from a Chrome-like profile", () => {
        const chromeLike = {
            ...makeProfile(),
            name: "chrome",
            http2: {
                ...makeProfile().http2,
                settingsOrder: [1, 2, 4, 6],
                grease: true,
                connectionWindowUpdate: 15663105,
                pseudoHeaderOrder: ["method", "authority", "scheme", "path"],
            },
        } as unknown as BrowserProfile;
        const config = profileHttp2Config(chromeLike);
        expect(config.settingsOrder).toEqual([1, 2, 4, 6]);
        expect(config.grease).toBe(true);
        expect(config.connectionWindowUpdate).toBe(15663105);
        expect(config.pseudoHeaderOrder).toEqual(["method", "authority", "scheme", "path"]);
    });

    it("includes the resolved SETTINGS map (re-uses profileHttp2Settings)", () => {
        const config = profileHttp2Config(makeProfile());
        expect(config.settings[Http2Settings.HEADER_TABLE_SIZE]).toBe(4096);
        expect(config.settings[Http2Settings.ENABLE_PUSH]).toBe(1);
        expect(config.settings[Http2Settings.MAX_CONCURRENT_STREAMS]).toBe(128);
    });

    it("defaults priorityFrames to an empty array (profiles do not declare them)", () => {
        // priorityFrames is not a profile field — it is an Http2Options field
        // that the fetch layer could set independently. The profile-driven
        // config always yields [] until a future profiles version declares it.
        const config = profileHttp2Config(makeProfile());
        expect(config.priorityFrames).toEqual([]);
    });

    it("derives the h2 header order from the profile's http1 order minus host/connection", () => {
        const profile = makeProfile();
        profile.http1.headerOrder = ["host", "connection", "user-agent", "accept", "cookie"];
        const config = profileHttp2Config(profile);
        // `host` is folded into `:authority` (and forbidden as a regular h2
        // header); `connection` is an h1 hop-by-hop header. Neither may order
        // an h2 HEADERS block.
        expect(config.headerOrder).toEqual(["user-agent", "accept", "cookie"]);
    });

    it("keeps chrome-140's http1 order for h2 — priority is not in it (the h2-only default appends)", () => {
        const config = profileHttp2Config(ChromeProfiles.chrome140);
        expect(config.headerOrder).toEqual([
            "sec-ch-ua",
            "sec-ch-ua-mobile",
            "sec-ch-ua-platform",
            "upgrade-insecure-requests",
            "user-agent",
            "accept",
            "sec-fetch-site",
            "sec-fetch-mode",
            "sec-fetch-user",
            "sec-fetch-dest",
            "accept-encoding",
            "accept-language",
        ]);
        expect(config.headerOrder).not.toContain("host");
        expect(config.headerOrder).not.toContain("connection");
        expect(config.headerOrder).not.toContain("priority");
    });
});

describe("profileHttp1Config", () => {
    it("defaults to title casing for a chromium-based profile (chrome)", () => {
        const config = profileHttp1Config({ ...makeProfile(), name: "chrome" } as BrowserProfile);
        expect(config.headerCasing).toBe("title");
    });

    it("defaults to title casing for edge", () => {
        const config = profileHttp1Config({ ...makeProfile(), name: "edge" } as BrowserProfile);
        expect(config.headerCasing).toBe("title");
    });

    it("matches chromium browsers case-insensitively", () => {
        // Shipped profiles use lowercase names, but be robust to capitalization.
        const config = profileHttp1Config({ ...makeProfile(), name: "Chrome" } as BrowserProfile);
        expect(config.headerCasing).toBe("title");
    });

    it("defaults to lowercase for a non-chromium profile", () => {
        const config = profileHttp1Config({ ...makeProfile(), name: "firefox" } as BrowserProfile);
        expect(config.headerCasing).toBe("lowercase");
    });

    it("always derives headerCasing from the browser name (chrome → title)", () => {
        // headerCasing is not a profile field — it is derived from the browser
        // family (chromium → title, others → lowercase). The http1 package's
        // HttpRequest carries the resolved casing to the wire serializer.
        const config = profileHttp1Config({ ...makeProfile(), name: "chrome" } as BrowserProfile);
        expect(config.headerCasing).toBe("title");
    });

    it("exposes the profile default headers and header order", () => {
        const config = profileHttp1Config(makeProfile());
        expect(config.defaultHeaders["user-agent"]).toBe("test/1.0");
        expect(config.defaultHeaders["accept"]).toBe("*/*");
        expect(config.headerOrder).toEqual(["user-agent", "accept"]);
    });
});

/**
 * Every cipher suite / named group / signature algorithm advertised by the
 * shipped chrome-140, firefox-128, and safari profiles must pass the
 * validation in `profileToTlsConfig` — the profiles package is the single
 * source of truth for the allow-list, so a profile that emits a value not in
 * `codes.ts` is a bug in the profile, not an allowable rejection.
 */
describe("shipped profiles pass fetch validation", () => {
    const chrome = ChromeProfiles.chrome140;
    const firefox = FirefoxProfiles.firefox128;
    const safari = SafariProfiles.safari17;

    it("chrome-140 TLS fingerprint passes — TLS 1.2 silently filtered, TLS 1.3 kept", () => {
        // Chrome profiles advertise TLS 1.2 alongside TLS 1.3 for middlebox
        // compatibility. The TLS layer negotiates TLS 1.3 only, so TLS 1.2
        // is silently dropped.
        const cfg = profileToTlsConfig(chrome, "example.com");
        expect(cfg.supportedVersions.map((v) => v.wire)).toEqual([0x0304]);
    });

    it("firefox-128 TLS fingerprint passes — TLS 1.2 silently filtered, TLS 1.3 kept", () => {
        const cfg = profileToTlsConfig(firefox, "example.com");
        expect(cfg.supportedVersions.map((v) => v.wire)).toEqual([0x0304]);
    });

    it("safari-17 TLS fingerprint passes — TLS 1.2/1.1/1.0 silently filtered, TLS 1.3 kept", () => {
        // Safari advertises legacy versions for compatibility. TLS 1.1/1.0
        // are unrecognized by toProtocolVersion and filtered; TLS 1.2 is
        // recognized but dropped. TLS 1.3 remains.
        const cfg = profileToTlsConfig(safari, "example.com");
        expect(cfg.supportedVersions.map((v) => v.wire)).toEqual([0x0304]);
    });

    it("every suite across the three profiles is in the allow-list", () => {
        const allSuites = new Set([
            ...chrome.tls.cipherSuites,
            ...firefox.tls.cipherSuites,
            ...safari.tls.cipherSuites,
        ]);
        for (const suite of allSuites) {
            const profile = makeProfile();
            profile.tls.cipherSuites = [suite];
            expect(() => profileToTlsConfig(profile, "h")).not.toThrow();
        }
    });

    it("every named group across the three profiles is in the allow-list", () => {
        const allGroups = new Set([
            ...chrome.tls.keyShareGroups,
            ...firefox.tls.keyShareGroups,
            ...safari.tls.keyShareGroups,
        ]);
        for (const group of allGroups) {
            const profile = makeProfile();
            profile.tls.keyShareGroups = [group];
            expect(() => profileToTlsConfig(profile, "h")).not.toThrow();
        }
    });

    it("every signature scheme across the three profiles is in the allow-list", () => {
        const allSchemes = new Set([
            ...chrome.tls.signatureAlgorithms,
            ...firefox.tls.signatureAlgorithms,
            ...safari.tls.signatureAlgorithms,
        ]);
        for (const scheme of allSchemes) {
            const profile = makeProfile();
            profile.tls.signatureAlgorithms = [scheme];
            expect(() => profileToTlsConfig(profile, "h")).not.toThrow();
        }
    });
});

/**
 * Sentinel test: a new key added to the IANA tables in `@browsercore/tls` must
 * immediately pass validation in `@browsercore/fetch` with no edit to fetch
 * itself. We simulate that by mocking the tls module to include an extra suite
 * / group / scheme, then asserting the validator accepts it.
 */
describe("sentinel: new IANA table keys pass validation without a fetch edit", () => {
    it("a new cipher suite added to tls IANA tables passes fetch validation", async () => {
        vi.resetModules();
        vi.doMock("@browsercore/tls", async (importOriginal) => {
            const actual = await importOriginal<typeof import("@browsercore/tls")>();
            return {
                ...actual,
                CIPHER_SUITE_CODES: {
                    ...actual.CIPHER_SUITE_CODES,
                    TLS_FUTURE_EXPERIMENTAL_SUITE: 0xbeef,
                },
            };
        });
        const { profileToTlsConfig: freshProfileToTlsConfig } = await import(
            "../src/profile.js"
        );
        const profile = makeProfile();
        profile.tls.cipherSuites = ["TLS_FUTURE_EXPERIMENTAL_SUITE"];
        expect(() => freshProfileToTlsConfig(profile, "h")).not.toThrow();
        vi.doUnmock("@browsercore/tls");
    });

    it("a new named group added to tls IANA tables passes fetch validation", async () => {
        vi.resetModules();
        vi.doMock("@browsercore/tls", async (importOriginal) => {
            const actual = await importOriginal<typeof import("@browsercore/tls")>();
            return {
                ...actual,
                NAMED_GROUP_CODES: {
                    ...actual.NAMED_GROUP_CODES,
                    futurePostQuantumGroup: 0xdead,
                },
            };
        });
        const { profileToTlsConfig: freshProfileToTlsConfig } = await import(
            "../src/profile.js"
        );
        const profile = makeProfile();
        profile.tls.keyShareGroups = ["futurePostQuantumGroup"];
        expect(() => freshProfileToTlsConfig(profile, "h")).not.toThrow();
        vi.doUnmock("@browsercore/tls");
    });

    it("a new signature scheme added to tls IANA tables passes fetch validation", async () => {
        vi.resetModules();
        vi.doMock("@browsercore/tls", async (importOriginal) => {
            const actual = await importOriginal<typeof import("@browsercore/tls")>();
            return {
                ...actual,
                SIGNATURE_SCHEME_CODES: {
                    ...actual.SIGNATURE_SCHEME_CODES,
                    ed448_experimental: 0xcafe,
                },
            };
        });
        const { profileToTlsConfig: freshProfileToTlsConfig } = await import(
            "../src/profile.js"
        );
        const profile = makeProfile();
        profile.tls.signatureAlgorithms = ["ed448_experimental"];
        expect(() => freshProfileToTlsConfig(profile, "h")).not.toThrow();
        vi.doUnmock("@browsercore/tls");
    });
});


