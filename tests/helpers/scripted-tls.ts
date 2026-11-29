/**
 * A scripted fake {@link TlsConnection} for the adapter/pump tests.
 *
 * Unlike the queue-based FakeTls in tls-adapter.test.ts, every read() call
 * hands the test a HANDLE: the test decides per call whether to resolve it
 * with a payload, reject it, or leave it pending — which is exactly the
 * control needed to script multi-record responses, pump stop/restart windows,
 * and pump failures. The call count exposes how many reads the adapter issued
 * (one pump vs. two, passthrough vs. eager reading).
 */

import { EventEmitter } from "node:events";
import type {
    AlertLevel,
    ApplicationData,
    CipherSuite,
    ProtocolVersion,
    ResumptionTicket,
    TlsConnection,
    TlsSessionId,
    TlsState,
} from "@browsercore/tls";

/** One in-flight tls.read() the test can settle. */
interface PendingTlsRead {
    readonly resolve: (record: ApplicationData) => void;
    readonly reject: (cause: unknown) => void;
}

export class ScriptedTls extends EventEmitter implements TlsConnection {
    public readonly id: TlsSessionId = "tls-scripted" as TlsSessionId;
    public readonly protocolVersion: ProtocolVersion = { name: "TLS 1.3", wire: 0x0304 };
    public readonly cipherSuite: CipherSuite = "TLS_AES_128_GCM_SHA256";
    public state: TlsState = {
        state: "open",
        sessionId: this.id,
        protocolVersion: this.protocolVersion,
        cipherSuite: this.cipherSuite,
    };
    /** Payloads handed to write(), in call order. */
    public readonly writes: Uint8Array[] = [];
    /** Number of read() calls — the probe for pump-count and eagerness assertions. */
    public readCallCount = 0;
    /** Number of close() calls — the probe for who closed the TLS connection. */
    public closeCalls = 0;
    private readonly pendingReads: PendingTlsRead[] = [];

    public write(data: Uint8Array): Promise<void> {
        this.writes.push(data);
        return Promise.resolve();
    }

    public read(): Promise<ApplicationData> {
        this.readCallCount++;
        return new Promise<ApplicationData>((resolve, reject) => {
            this.pendingReads.push({ resolve, reject });
        });
    }

    public close(): Promise<void> {
        this.closeCalls++;
        return Promise.resolve();
    }

    public sendAlert(_level: AlertLevel, _description: number): Promise<void> {
        return Promise.resolve();
    }

    public getResumptionTicket(_serverName: string): ResumptionTicket | undefined {
        return undefined;
    }

    /** How many read() calls are currently unresolved. */
    public get pendingReadCount(): number {
        return this.pendingReads.length;
    }

    /** Settle the OLDEST pending read() with a decrypted payload. */
    public resolveRead(payload: Uint8Array): void {
        const pending = this.pendingReads.shift();
        if (pending === undefined) {
            throw new Error("resolveRead: no pending tls.read() to settle");
        }
        pending.resolve({ payload });
    }

    /** Reject the OLDEST pending read(). */
    public rejectRead(cause: unknown): void {
        const pending = this.pendingReads.shift();
        if (pending === undefined) {
            throw new Error("rejectRead: no pending tls.read() to settle");
        }
        pending.reject(cause);
    }

    /** Mutate the lifecycle state (e.g. to closed) for pump-start guard tests. */
    public setState(next: TlsState): void {
        this.state = next;
    }
}
