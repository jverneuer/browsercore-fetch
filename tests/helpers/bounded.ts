/**
 * Bounded awaiting for regression tests.
 *
 * WHY: the defect this suite guards against is a REQUEST THAT HANGS (HTTP/1.1
 * over TLS never delivered its response and waited out the full timeout). A
 * plain `await` would turn that regression into a slow test-suite-wide timeout
 * instead of a focused failure, so every await on request/pump behaviour in
 * these tests races a short reject-on-timeout promise: a regression fails fast
 * with a message naming what never settled.
 */

/** Race `promise` against a short timer so a hang fails fast, not at test timeout. */
export function bounded<T>(promise: Promise<T>, label: string, timeoutMs = 2_000): Promise<T> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    return Promise.race([
        promise,
        new Promise<never>((_, reject) => {
            timer = setTimeout(() => {
                reject(new Error(`bounded await timed out after ${timeoutMs}ms: ${label}`));
            }, timeoutMs);
        }),
    ]).finally(() => {
        if (timer !== undefined) {
            clearTimeout(timer);
        }
    });
}

/**
 * Let every pending microtask and one macrotask settle before asserting.
 * The pump resolves its reads on microtask continuations; a macrotask tick
 * guarantees the whole continuation chain (deliver → loop → next read) has
 * run before the test observes counters.
 */
export function tick(): Promise<void> {
    return new Promise((resolve) => {
        setTimeout(resolve, 0);
    });
}
