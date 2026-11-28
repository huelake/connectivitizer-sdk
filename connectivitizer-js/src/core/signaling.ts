import { utf8Decode } from './bytes.js';
import { ConnectivitizerError, ErrorCodes } from './errors.js';
import type { Platform, WebSocketConnection } from './platform.js';
import { Deferred, withTimeout } from './streams.js';
import { PROTOCOL_REVISION, SDK_VERSION } from './version.js';

// The signaling channel (protocol section 8): one WebSocket to the control plane that says who
// wants to talk to whom and how to reach them. It never carries application data.

export interface SignalEnvelope {
  t: string;
  id?: string;
  re?: string;
  d?: Record<string, unknown>;
}

export interface ServiceDeclaration {
  name: string;
  protocol?: string;
  compat?: boolean;
}

export interface SignalHello {
  caps: string[];
  fp?: string;
  /** The application's own version, set by the application. */
  agentVersion?: string;
  platform?: string;
  /** The library: `js`, `react-native`. */
  sdk?: string;
  /** The library's own version. */
  sdkVersion?: string;
  /** The revision of the protocol the library implements. */
  protocol?: number;
  services?: ServiceDeclaration[];
}

/** What every `hello` of this library says about the library itself (protocol section 8). */
export function libraryHello(platform: Platform): Pick<SignalHello, 'sdk' | 'sdkVersion' | 'protocol'> {
  return { sdk: platform.sdk ?? 'js', sdkVersion: platform.sdkVersion ?? SDK_VERSION, protocol: PROTOCOL_REVISION };
}

export interface SignalWelcome {
  endpointType: string;
  endpointId: string;
  workspaceId: string;
  heartbeatSeconds?: number;
  stunServers?: string[];
  serverTime?: number;
  /** The key ids grants may currently be signed with (protocol section 11.6). */
  grantKeys?: string[];
}

export interface SignalPeer {
  type: string;
  id: string;
  name?: string;
  fp?: string;
  caps?: string[];
}

export interface SignalConnectGrant {
  sid: string;
  grant: string;
  peer: SignalPeer;
}

/** An endpoint that is not welcomed within this time counts the attempt as failed (protocol section 8.1). */
const HELLO_TIMEOUT_MS = 10_000;
const PING_INTERVAL_MS = 25_000;
/** A connection on which nothing arrived for this long is treated as dead. */
const SILENCE_LIMIT_MS = 70_000;
/** The wait after `RATE_LIMITED` when the control plane named none. */
const DEFAULT_RETRY_AFTER_SECONDS = 1;

/** The `RATE_LIMITED` refusal of a message that is held back for another `retryAfter` seconds. */
function rateLimited(type: string, retryAfterSeconds: number): ConnectivitizerError {
  return new ConnectivitizerError(ErrorCodes.RateLimited, `The control plane asked not to send '${type}' again for ${retryAfterSeconds} s.`, { retryAfter: retryAfterSeconds });
}

/** Reports kept while they cannot be sent; when there are more, the oldest are dropped. */
const MAX_QUEUED_REPORTS = 32;

/**
 * The `session.update` reports of one endpoint. A report is sent at once when it can be; one that cannot - no
 * connection, or reports held back after `RATE_LIMITED` - waits for the next connection or for the end of that wait.
 * Each report is sent once and never repeated.
 */
export class ReportQueue {
  private readonly queue: Record<string, unknown>[] = [];
  private timer: ReturnType<typeof setTimeout> | null = null;
  private stopped = false;

  /** @param connection the signaling connection of this moment, if any. */
  constructor(private readonly connection: () => SignalingClient | null) {}

  /** Reports not sent yet. */
  get pending(): number {
    return this.queue.length;
  }

  add(update: Record<string, unknown>): void {
    this.queue.push(update);
    if (this.queue.length > MAX_QUEUED_REPORTS) {
      this.queue.shift();
    }
    this.flush();
  }

  /** Sends what waits, as far as the connection of this moment allows. */
  flush(): void {
    const signaling = this.connection();
    if (!signaling?.isOpen) {
      return;
    }
    const heldBack = signaling.heldBackFor('session.update');
    if (heldBack > 0) {
      if (this.stopped) {
        return;
      }
      this.timer ??= setTimeout(() => {
        this.timer = null;
        this.flush();
      }, heldBack);
      return;
    }
    while (this.queue.length > 0) {
      try {
        signaling.send('session.update', this.queue[0]);
      } catch {
        // Closed or held back meanwhile: the rest waits.
        return;
      }
      this.queue.shift();
    }
  }

  /** No more waiting for the end of a `RATE_LIMITED` wait (the endpoint is shutting down). */
  stop(): void {
    this.stopped = true;
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = null;
    }
  }
}

export class SignalingClient {
  /** What the control plane answered to `hello`. */
  welcome!: SignalWelcome;

  /** Called for every message that is not the reply to a request. */
  onMessage: ((message: SignalEnvelope) => void) | null = null;

  private readonly pending = new Map<string, Deferred<SignalEnvelope>>();
  /** Message types the control plane refused with `RATE_LIMITED`: not sent again before then (`Date.now()` milliseconds). */
  private readonly notBefore = new Map<string, number>();
  private readonly closedSignal = new Deferred<string>();
  private nextId = 1;
  private lastReceived = Date.now();
  private timer: ReturnType<typeof setInterval> | null = null;

  private constructor(private readonly socket: WebSocketConnection) {}

  /** Resolves with the reason once the connection is over. */
  get closed(): Promise<string> {
    return this.closedSignal.promise;
  }

  get isOpen(): boolean {
    return !this.closedSignal.settled;
  }

  static async connect(platform: Platform, url: string, accessToken: string, hello: SignalHello, extraHeaders: Record<string, string> = {}): Promise<SignalingClient> {
    let socket: WebSocketConnection;
    try {
      socket = await platform.connectWebSocket(url, { Authorization: `Bearer ${accessToken}`, ...extraHeaders });
    } catch (error) {
      // A refusal the adapter could read (the token is not accepted) is passed on as it is.
      if (error instanceof ConnectivitizerError && (error.code === ErrorCodes.Unauthenticated || error.code === ErrorCodes.Forbidden)) {
        throw error;
      }
      // A control plane that is full says when to come back (503 with Retry-After).
      const retryAfter = error instanceof ConnectivitizerError ? error.retryAfter : undefined;
      throw new ConnectivitizerError(ErrorCodes.SignalingUnavailable, 'The signaling channel could not be opened.', { cause: error, retryAfter });
    }

    const client = new SignalingClient(socket);
    socket.onMessage = (data) => client.receive(data);
    socket.onClose = (_code, reason) => client.finish(reason || ErrorCodes.SignalingUnavailable);
    try {
      const reply = await client.request('hello', hello as unknown as Record<string, unknown>, HELLO_TIMEOUT_MS);
      if (reply.t !== 'welcome' || !reply.d) {
        throw new ConnectivitizerError(ErrorCodes.SignalingUnavailable, 'The control plane did not welcome this endpoint.');
      }
      client.welcome = reply.d as unknown as SignalWelcome;
    } catch (error) {
      client.close();
      throw error;
    }
    // Some runtimes hide WebSocket pings from the application, so liveness is checked with messages.
    client.timer = setInterval(() => client.keepAlive(), PING_INTERVAL_MS);
    return client;
  }

  /**
   * Sends a message that expects no reply. Rejects with `RATE_LIMITED` while the control plane asked not to send this
   * type of message again yet.
   */
  send(type: string, data: Record<string, unknown>): void {
    this.holdBack(type);
    this.write({ t: type, d: data });
  }

  /**
   * Sends a request and waits for its reply. An `error` reply rejects with the platform's code. After `RATE_LIMITED`
   * the same type of request is not sent again before its `retryAfter` has passed: until then it rejects at once with
   * `RATE_LIMITED` and the time still to wait.
   */
  async request(type: string, data: Record<string, unknown>, timeoutMs: number): Promise<SignalEnvelope> {
    this.holdBack(type);
    const id = String(this.nextId++);
    const reply = new Deferred<SignalEnvelope>();
    this.pending.set(id, reply);
    try {
      this.write({ t: type, id, d: data });
      const envelope = await withTimeout(reply.promise, timeoutMs, () => new ConnectivitizerError(ErrorCodes.SignalingTimeout, `The control plane did not answer '${type}' in time.`));
      if (envelope.t === 'error') {
        const code = typeof envelope.d?.code === 'string' ? envelope.d.code : ErrorCodes.InvalidRequest;
        let retryAfter = typeof envelope.d?.retryAfter === 'number' ? envelope.d.retryAfter : undefined;
        if (code === ErrorCodes.RateLimited) {
          // The refusal names the type it holds back; it is the type of this request unless it says otherwise.
          retryAfter = this.limit(typeof envelope.d?.type === 'string' ? envelope.d.type : type, retryAfter);
        }
        const minProtocol = typeof envelope.d?.minProtocol === 'number' ? envelope.d.minProtocol : undefined;
        throw new ConnectivitizerError(code, typeof envelope.d?.message === 'string' ? envelope.d.message : `The control plane refused '${type}' (${code}).`, { retryAfter, minProtocol });
      }
      return envelope;
    } finally {
      this.pending.delete(id);
    }
  }

  /** Milliseconds until a message of this type may be sent again after `RATE_LIMITED`; 0 when it may be sent now. */
  heldBackFor(type: string): number {
    return Math.max(0, (this.notBefore.get(type) ?? 0) - Date.now());
  }

  private holdBack(type: string): void {
    const waitMs = this.heldBackFor(type);
    if (waitMs > 0) {
      throw rateLimited(type, Math.ceil(waitMs / 1000));
    }
  }

  /** Records a `RATE_LIMITED` refusal of one type of message; returns the wait in seconds. */
  private limit(type: string, retryAfter: unknown): number {
    const seconds = typeof retryAfter === 'number' && Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter : DEFAULT_RETRY_AFTER_SECONDS;
    this.notBefore.set(type, Math.max(this.notBefore.get(type) ?? 0, Date.now() + seconds * 1000));
    return seconds;
  }

  close(): void {
    this.finish(ErrorCodes.SessionClosed);
    try {
      this.socket.close(1000, '');
    } catch {
      // Already gone.
    }
  }

  private write(envelope: SignalEnvelope): void {
    if (!this.isOpen) {
      throw new ConnectivitizerError(ErrorCodes.SignalingUnavailable, 'The signaling channel is closed.');
    }
    try {
      this.socket.send(JSON.stringify(envelope));
    } catch (error) {
      throw new ConnectivitizerError(ErrorCodes.SignalingUnavailable, 'The signaling channel is closed.', { cause: error });
    }
  }

  private receive(data: Uint8Array | string): void {
    this.lastReceived = Date.now();
    let envelope: SignalEnvelope;
    try {
      envelope = JSON.parse(typeof data === 'string' ? data : utf8Decode(data)) as SignalEnvelope;
    } catch {
      return;
    }
    if (!envelope || typeof envelope.t !== 'string') {
      return;
    }
    if (envelope.re !== undefined && this.pending.has(envelope.re)) {
      this.pending.get(envelope.re)!.resolve(envelope);
      return;
    }
    if (envelope.t === 'pong') {
      return;
    }
    if (envelope.t === 'error' && envelope.d?.code === ErrorCodes.RateLimited) {
      // A refusal that answers no request refers to a message sent without an id; `type` names which. A control plane
      // that leaves it out means the reports (`session.update`), the only such message that comes often enough. Held
      // back for that long, never repeated.
      this.limit(typeof envelope.d.type === 'string' ? envelope.d.type : 'session.update', envelope.d.retryAfter);
      return;
    }
    try {
      this.onMessage?.(envelope);
    } catch {
      // A handler that throws must not take the channel down with it.
    }
  }

  private keepAlive(): void {
    if (Date.now() - this.lastReceived > SILENCE_LIMIT_MS) {
      this.finish(ErrorCodes.SignalingUnavailable);
      try {
        this.socket.close(1001, '');
      } catch {
        // Already gone.
      }
      return;
    }
    try {
      this.write({ t: 'ping', id: 'k' + this.nextId++ });
    } catch {
      // The close handler takes care of the rest.
    }
  }

  private finish(reason: string): void {
    if (this.closedSignal.settled) {
      return;
    }
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    this.closedSignal.resolve(reason);
    const error = new ConnectivitizerError(reason === ErrorCodes.SessionClosed ? ErrorCodes.SignalingUnavailable : reason, `The signaling channel closed (${reason}).`);
    for (const waiter of this.pending.values()) {
      waiter.reject(error);
    }
    this.pending.clear();
  }
}
