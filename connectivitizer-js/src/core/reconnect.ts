import { ConnectivitizerError } from './errors.js';

// When to try again after a connection to the control plane failed or was lost (protocol section 8.1). Every wait is
// random, so that a fleet refused or dropped together does not come back together.

const START_MS = 1_000;
const MAX_MS = 300_000;

/**
 * The back-off of one endpoint: it starts at 1 s and doubles up to 5 minutes with every attempt that does not
 * reach `welcome` and with every loss of a connection; only `welcome` resets it. Each method returns the time to wait before the next attempt.
 */
export class Backoff {
  private current = START_MS;

  /** @param random a number in [0, 1), as `Math.random` gives (timing only; never key material). */
  constructor(private readonly random: () => number = Math.random) {}

  /** The back-off at this moment, in milliseconds. */
  get value(): number {
    return this.current;
  }

  /** `welcome`: back to 1 s. */
  reset(): void {
    this.current = START_MS;
  }

  /**
   * After an attempt that did not reach `welcome`: a random time between half and the whole back-off. When the
   * control plane named a delay (in seconds), that delay plus a random 0 to 25 % of it, if that is longer.
   */
  failed(retryAfterSeconds?: number): number {
    let wait = this.current / 2 + (this.random() * this.current) / 2;
    if (retryAfterSeconds !== undefined && retryAfterSeconds > 0) {
      wait = Math.max(wait, retryAfterSeconds * 1000 * (1 + 0.25 * this.random()));
    }
    this.double();
    return wait;
  }

  /** After losing a connection that had reached `welcome`: a random 1 to 5 s; the back-off continues from there. */
  dropped(): number {
    this.double();
    return START_MS + this.random() * 4_000;
  }

  /** Closed with `CONFLICT`, another connection of the same device took over: a random 15 to 30 s. */
  conflict(): number {
    this.double();
    return 15_000 + this.random() * 15_000;
  }

  private double(): void {
    this.current = Math.min(this.current * 2, MAX_MS);
  }
}

/** The wait of a device before its first login, a random 0 to 1 s, so that devices powered on together do not log in in the same instant. */
export const deviceStartDelay = (random: () => number = Math.random): number => random() * START_MS;

/** The delay the control plane asked for with a refusal, in seconds, if it named one. */
export function retryAfterOf(error: unknown): number | undefined {
  return error instanceof ConnectivitizerError ? error.retryAfter : undefined;
}

/** Reads a `Retry-After` header: seconds, or an HTTP date. */
export function parseRetryAfter(value: string | null | undefined, nowMs: number = Date.now()): number | undefined {
  if (!value) {
    return undefined;
  }
  const text = value.trim();
  if (/^\d+$/.test(text)) {
    const seconds = Number.parseInt(text, 10);
    return seconds > 0 ? seconds : undefined;
  }
  const at = Date.parse(text);
  return Number.isNaN(at) || at <= nowMs ? undefined : Math.ceil((at - nowMs) / 1000);
}

/** For tests: the random source of reconnect waits and how a wait is waited. */
export interface ReconnectTiming {
  random?: () => number;
  /** Waits `ms` milliseconds. The SDK stops waiting by itself when it is stopped. */
  wait?: (ms: number) => Promise<void>;
}
