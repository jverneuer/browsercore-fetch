/**
 * Manual-advance {@link Clock} for deterministic resend tests — the same
 * harness deterministic-clock.test.ts uses, shared so the stale-connection
 * suites can drive attempt timers at exact virtual instants with zero real
 * timers. Every armed delay is recorded in `arms` so a test can assert the
 * per-attempt timer re-arming (each attempt gets the FULL timeoutMs again).
 */

import type { Clock, TimerHandle } from "../../src/types.js";

/** A scheduled virtual timer. The object itself is the opaque TimerHandle. */
interface VirtualTimer {
    readonly dueMs: number;
    readonly sequence: number;
    fire(): void;
}

export class ManualClock implements Clock {
    private wallMs: number;
    private monoMs = 0;
    private nextSequence = 0;
    private readonly pendingTimers = new Set<VirtualTimer>();
    /** Milliseconds of every `setTimeout` call, in order — for re-arm assertions. */
    public readonly arms: number[] = [];

    constructor(wallMs = 1_700_000_000_000) {
        this.wallMs = wallMs;
    }

    public now(): number {
        return this.wallMs;
    }

    public monotonic(): number {
        return this.monoMs;
    }

    public sleep(ms: number): Promise<void> {
        return new Promise<void>((resolve) => {
            this.setTimeout(ms, resolve);
        });
    }

    public setTimeout(ms: number, fn: () => void): TimerHandle {
        const timer: VirtualTimer = {
            dueMs: this.monoMs + ms,
            sequence: this.nextSequence++,
            fire: fn,
        };
        this.pendingTimers.add(timer);
        this.arms.push(ms);
        return timer;
    }

    public clearTimeout(handle: TimerHandle): void {
        this.pendingTimers.delete(handle as VirtualTimer);
    }

    /** Advance monotonic + wall time and fire every due timer in due order. */
    public advance(ms: number): void {
        this.monoMs += ms;
        this.wallMs += ms;
        const due = Array.from(this.pendingTimers)
            .filter((timer) => timer.dueMs <= this.monoMs)
            .sort((a, b) => a.sequence - b.sequence);
        for (const timer of due) {
            this.pendingTimers.delete(timer);
            timer.fire();
        }
    }
}
