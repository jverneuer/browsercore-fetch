/**
 * `createClient` validates the keys INSIDE `tls.certificatePolicy` (#100).
 *
 * A misspelled sub-policy key used to be accepted and silently dropped: under
 * `"custom"` with a runtime root store available, a typo'd `trustAnchorzzz`
 * left verification on the PUBLIC roots instead of the pinned private CA — a
 * pinning bypass by typo. `@browsercore/tls` 0.6.0 rejects unknown keys at
 * `connectTls` entry; fetch raises its own typed `FetchConfigError` at the
 * `createClient` call site instead, naming every unknown key, before any I/O.
 */

import { describe, expect, it, vi } from "vitest";
import type { CertificatePolicy } from "@browsercore/tls";
import type { Transport } from "@browsercore/transport";
import { createClient, FetchConfigError, type FetchClientOptions } from "../src/index.js";
import { createTestPlatform } from "./helpers/test-platform.js";

/** Client options carrying one custom-mode policy plus a dial spy. */
function attempt(
    certificatePolicy: CertificatePolicy,
): { readonly options: FetchClientOptions; readonly dial: ReturnType<typeof vi.fn> } {
    const dial = vi.fn<() => Promise<Transport>>();
    return {
        options: {
            platform: createTestPlatform(),
            tls: { certificateVerification: "custom", certificatePolicy },
            transportFactory: dial,
        },
        dial,
    };
}

describe("certificatePolicy key-set validation at createClient (#100)", () => {
    it("a misspelled key next to a real one raises FetchConfigError naming only the unknown key", () => {
        const { options } = attempt({ minimumRsaKeyBits: 2048, enforceNameConstraint: false } as CertificatePolicy);
        try {
            createClient(options);
            expect.unreachable("createClient should have rejected the misspelled sub-policy key");
        } catch (err) {
            expect(err).toBeInstanceOf(FetchConfigError);
            expect((err as FetchConfigError).kind).toBe("FetchConfigError");
            expect((err as FetchConfigError).details["keys"]).toEqual(["enforceNameConstraint"]);
        }
    });

    it("two misspelled keys are all named", () => {
        const { options } = attempt({ minimumRsaKeyBit: 2048, enforceNameConstraint: false } as CertificatePolicy);
        try {
            createClient(options);
            expect.unreachable("createClient should have rejected both misspelled sub-policy keys");
        } catch (err) {
            expect(err).toBeInstanceOf(FetchConfigError);
            expect((err as FetchConfigError).details["keys"]).toEqual([
                "minimumRsaKeyBit",
                "enforceNameConstraint",
            ]);
        }
    });

    it("a misspelled trustAnchorzzz under custom mode is a key error, not an anchors-supply error", () => {
        // The pinning-bypass-by-typo shape: a runtime root store IS available,
        // so the old code fell back to the public roots and later blamed the
        // chain. Construction must fail HERE instead.
        const { options } = attempt({ trustAnchorzzz: [new Uint8Array([0x30, 0x02])] } as CertificatePolicy);
        try {
            createClient(options);
            expect.unreachable("createClient should have rejected trustAnchorzzz");
        } catch (err) {
            expect(err).toBeInstanceOf(FetchConfigError);
            expect((err as FetchConfigError).details["keys"]).toEqual(["trustAnchorzzz"]);
            // Not the anchor-entry failure the old code would reach at dial.
            expect((err as FetchConfigError).details["index"]).toBeUndefined();
        }
    });

    it("a correct certificatePolicy still constructs", () => {
        const { options } = attempt({ verifyHostname: true, allowUntrustedRoot: true });
        const client = createClient(options);
        expect(client.id).toBeTruthy();
    });

    it("no dial is attempted when the key set is invalid", () => {
        const { options, dial } = attempt({ trustAnchorzzz: [] } as CertificatePolicy);
        try {
            createClient(options);
            expect.unreachable("createClient should have rejected the misspelled sub-policy key");
        } catch (err) {
            expect(err).toBeInstanceOf(FetchConfigError);
        }
        expect(dial).not.toHaveBeenCalled();
    });
});
