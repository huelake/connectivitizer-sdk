import { GrantVerifier, PlatformApi, type ReachableDevice, type TokenResponse } from './api.js';
import { base64Decode, base64Encode } from './bytes.js';
import { DirectAttempt, DirectFailureReasons, peerReflexiveFor } from './direct/attempt.js';
import { ConnectivitizerError, ErrorCodes, codeOf } from './errors.js';
import { Capabilities, ConnectionModes, E2eMethods, Roles, type SessionGrant, e2eMethodOf } from './grants.js';
import { type SharedKey, parseSharedKey } from './noise.js';
import type { Platform } from './platform.js';
import { Backoff, type ReconnectTiming, retryAfterOf } from './reconnect.js';
import { RelayPath } from './relayPath.js';
import { type ConnectionInfo, type SecureLayer, TunnelSession } from './session.js';
import { ReportQueue, type SignalConnectGrant, type SignalEnvelope, SignalingClient, libraryHello } from './signaling.js';
import { Deferred, delay, settledWithin, withTimeout } from './streams.js';

export interface ClientOptions {
  /** Base URL of the Connectivitizer API. */
  apiUrl?: string;

  /**
   * How the application authenticates:
   *  - `apiKey`: with its API key (`czk_…`);
   *  - `signIn`: as an application whose user signed in with a Connectivitizer account. The
   *    workspace is the one the user chose; `client` is the name the application appears under
   *    in that workspace;
   *  - `getToken`: with a function that returns a fresh token, for anything else.
   */
  auth: { apiKey: string } | { signIn: SignInOptions } | { getToken: () => Promise<TokenResponse> };

  /**
   * The key (or keys) this application shares with devices, as `czs_…` text or parsed. With
   * several, the one named like the device is used, else the one named `default`. The platform
   * never sees them.
   */
  sharedKey?: string | SharedKey | readonly SharedKey[];

  /** When true, never attempt a peer-to-peer connection and always use the relay. */
  disableDirect?: boolean;

  /** STUN servers (`host:port`) to learn the public address from, instead of the ones the platform announces. */
  stunServers?: readonly string[];

  /**
   * Diagnostics: one line per step of a session (grant, the peer-to-peer attempt, the path taken), to find out
   * why a session went through the relay. The lines contain this endpoint's and the peer's network addresses,
   * never keys or content.
   */
  log?: (line: string) => void;

  /** Certificate layer of the runtime, where there is one (Node.js). Set by the platform adapter. */
  certificates?: CertificateSupport;

  platform: Platform;

  /** @internal For tests: the random source and the waiting of the retry back-off. */
  timing?: ReconnectTiming;
}

export interface SignInOptions {
  workspaceId: string;

  /** The name of this application, e.g. `example-app`. Devices can be restricted to named clients. */
  client: string;

  /** The signed-in user's access token, refreshed by the application as needed. */
  getAccessToken: () => Promise<string>;
}

/** What a runtime that can do the certificate layer contributes to a client or an agent. */
export interface CertificateSupport {
  /** Fingerprint of this endpoint's identity, announced to the platform. */
  fingerprint: string;
  /** PEM of the certificate plus the proof that registers it (protocol section 11.3). */
  registration(secret: string, timestamp: number): { identityCertificatePem: string; timestamp: number; identitySignature: string };
  /** True when a certificate of the device is pinned locally (then certificates are preferred over a shared key). */
  hasPinFor(device: string): boolean;
  /** The layer for one session, given what the platform said about the peer. */
  layerFor(device: string, peer: { id: string; name?: string }, grant: SessionGrant): SecureLayer;
}

/**
 * @internal What a device contributes when it opens sessions itself: its own connection to the platform. The
 * client then logs in nowhere, and the connection stays the device's to close.
 */
export interface DeviceSignaling {
  /** The device's signaling connection; waits until the device is connected. */
  connected(): Promise<SignalingClient>;
  /** The connection as it is at this moment, or null while the device is not connected. */
  current(): SignalingClient | null;
  /** The time by the control plane's clock, as the device keeps it. */
  nowSeconds(): number;
  /** The device's verifier of grants, which knows the keys its `welcome` named. */
  grants: GrantVerifier;
  /** Called when the opening of a session is over, whether it succeeded or not. */
  opened(sessionId: string): void;
  log(message: string): void;
}

const ANSWER_TIMEOUT_MS = 15_000;

/** Login refusals after which an application stops reconnecting (protocol section 8.1). */
const FINAL_LOGIN_CODES: readonly string[] = [ErrorCodes.Unauthenticated, ErrorCodes.CredentialRevoked, ErrorCodes.DeviceRevoked];
/** How long a direct path is looked for before the relay is used instead. */
const DIRECT_BUDGET_MS = 3_000;

function toKeys(value: ClientOptions['sharedKey']): SharedKey[] {
  if (value === undefined) {
    return [];
  }
  if (typeof value === 'string') {
    return [parseSharedKey(value)];
  }
  return Array.isArray(value) ? [...(value as readonly SharedKey[])] : [value as SharedKey];
}

/**
 * The calling side: an application that connects to services on devices.
 *
 * ```ts
 * const client = createClient({ auth: { apiKey }, sharedKey });
 * const session = await client.connect('living-room-lamp', ['api']);
 * const response = await session.fetch('api', '/state');
 * console.log(session.info.mode); // direct or e2e-relay - as verified by this endpoint
 * ```
 */
export class ConnectivitizerClient {
  private readonly api: PlatformApi;
  private readonly grants: GrantVerifier;
  private readonly keys: SharedKey[];
  private readonly answers = new Map<string, Deferred<{ accept: boolean; error?: string }>>();
  private readonly candidates = new Map<string, Deferred<Uint8Array>>();
  private readonly sessions = new Map<string, TunnelSession>();
  /** The sessions this client asked for, from the grant until they have ended. */
  private readonly own = new Set<string>();
  /** Connect requests the platform has not answered yet. */
  private requesting = 0;
  private signaling: SignalingClient | null = null;
  private connecting: Promise<SignalingClient> | null = null;
  /** Resolves when the next signaling connection is welcomed: wakes renewals that wait to try again. */
  private welcomed = new Deferred<void>();
  /** Running while the connection is lost and sessions (or reports about them) still need it. */
  private reconnecting: Promise<void> | null = null;
  /** The code of the last failed login, when it was the login itself that failed. */
  private loginRefusal: string | null = null;
  /** `session.update` messages, also those waiting for a connection or for the end of a `RATE_LIMITED` wait. */
  private readonly reports = new ReportQueue(() => (this.device ? this.device.current() : this.signaling));
  private readonly stopSignal = new Deferred<void>();
  private clockOffset = 0;
  private closed = false;

  /** @param device @internal Set by a device that opens sessions over its own signaling connection. */
  constructor(private readonly options: ClientOptions, private readonly device?: DeviceSignaling) {
    this.keys = toKeys(options.sharedKey);
    if (this.keys.length === 0 && !options.certificates) {
      throw new ConnectivitizerError(ErrorCodes.InvalidRequest, 'An application needs a shared key (or, in Node.js, a certificate identity): without either there is nothing to encrypt end to end with.');
    }
    this.api = new PlatformApi(options.apiUrl, options.platform);
    // A device's calling half verifies with the device's keys: those the device's welcome named.
    this.grants = device?.grants ?? new GrantVerifier(this.api, () => this.nowSeconds());
  }

  /** The current time by the control plane's clock, which is what grants are judged against. */
  private nowSeconds(): number {
    if (this.device) {
      return this.device.nowSeconds();
    }
    return Math.floor(Date.now() / 1000) + this.clockOffset;
  }

  /**
   * Opens a session to `device` (its name or id) for the named services. Rejects with a
   * {@link ConnectivitizerError}; there is no silent fallback to a weaker mode.
   *
   * `RATE_LIMITED` is never final: the error's `retryAfter` says in how many seconds to ask again. Until then a new
   * request is refused the same way without being sent.
   *
   * A session belongs to this client, not to its connection to the platform: when that connection is lost the
   * session keeps running, and the client reconnects and renews the session's lease over the new connection.
   */
  async connect(device: string, services: string[]): Promise<TunnelSession> {
    if (this.closed) {
      throw new ConnectivitizerError(ErrorCodes.SessionClosed, 'The client is closed.');
    }
    const sharedKey = this.selectSharedKey(device);
    const signaling = await this.ensureSignaling();

    let granted: SignalConnectGrant;
    this.requesting++;
    try {
      const reply = await signaling.request('connect.request', { device, services, e2e: this.acceptableE2e(device, sharedKey) }, ANSWER_TIMEOUT_MS);
      granted = reply.d as unknown as SignalConnectGrant;
      if (reply.t !== 'connect.grant' || !granted?.sid || !granted.grant || !granted.peer) {
        throw new ConnectivitizerError(ErrorCodes.InvalidRequest, 'The control plane sent an unexpected answer.');
      }
      this.own.add(granted.sid);
    } finally {
      if (--this.requesting === 0 && this.device) {
        // On a device's connection, candidates of sessions opened to it pass by as well. Those kept while
        // the session id of this request was unknown are dropped.
        for (const other of [...this.candidates.keys()]) {
          if (!this.own.has(other)) {
            this.candidates.delete(other);
          }
        }
      }
    }
    const sessionId = granted.sid;
    const log = (text: string): void => {
      try {
        if (!this.device) {
          this.options.log?.(`${device} session ${sessionId.slice(0, 8)}: ${text}`);
        } else if (text.startsWith('direct: ')) {
          // A device's log carries the lines of the direct attempt, in the form of its other session lines.
          this.device.log(`session ${sessionId}: ${text}`);
        }
      } catch {
        // Diagnostics must never break a session.
      }
    };

    let attempt: DirectAttempt | null = null;
    try {
      let answer: { accept: boolean; error?: string };
      try {
        answer = await withTimeout(this.waiter(this.answers, sessionId).promise, ANSWER_TIMEOUT_MS,
          () => new ConnectivitizerError(ErrorCodes.SignalingTimeout, 'The device did not answer the connection request in time.'));
      } finally {
        this.answers.delete(sessionId);
      }
      if (!answer.accept) {
        const code = answer.error ?? ErrorCodes.DeviceRejected;
        throw new ConnectivitizerError(code, `The device refused the connection (${code}).`);
      }

      const validation = await this.grants.validate(granted.grant, true);
      const grant = validation.grant;
      if (!grant || grant.jti !== sessionId) {
        throw new ConnectivitizerError(validation.error ?? ErrorCodes.GrantInvalid, 'The session grant could not be verified.');
      }
      if (grant.modes.includes(ConnectionModes.Compatibility)) {
        throw new ConnectivitizerError(ErrorCodes.NoPermittedMode, 'The session grant offers a mode this endpoint does not take part in.');
      }

      // The grant names the end-to-end layer; this endpoint must be able to run exactly that one.
      const method = e2eMethodOf(grant);
      const bySharedKey = method === E2eMethods.SharedKey;
      if (bySharedKey ? !sharedKey : method !== E2eMethods.Tls13 || !this.options.certificates) {
        throw new ConnectivitizerError(ErrorCodes.E2eNoCommonMethod, `The session was granted with the end-to-end layer '${method}', which this application is not set up for.`);
      }
      const certificateLayer = bySharedKey ? undefined : this.options.certificates!.layerFor(device, granted.peer, grant);
      const peerLabel = granted.peer.name ?? device;
      const common = {
        platform: this.options.platform,
        role: Roles.Initiator,
        grantToken: granted.grant,
        grant,
        sharedKeys: bySharedKey ? [sharedKey!] : undefined,
        certificateLayer,
        peerLabel,
        nowSeconds: () => this.nowSeconds(),
      };

      const peerCaps = granted.peer.caps ?? [];
      const relayPermitted = grant.modes.includes(ConnectionModes.E2eRelay) && !!grant.relay;
      const canDirect = !this.options.disableDirect && !!this.options.platform.udp;
      const peerSupportsDirect = peerCaps.includes(Capabilities.PathUdpKcp);
      const directPermitted = grant.modes.includes(ConnectionModes.Direct) && canDirect && peerSupportsDirect;
      let directFailure: string | undefined = directPermitted ? undefined
        : !canDirect || !peerSupportsDirect ? DirectFailureReasons.PeerNoDirectSupport
        : DirectFailureReasons.PolicyRelayOnly;
      const stunServers = this.options.stunServers ?? signaling.welcome.stunServers ?? [];
      log(`granted ${grant.modes.join(', ')} (e2e ${method}); this app: UDP ${this.options.platform.udp ? 'yes' : 'no'}${this.options.disableDirect ? ', direct disabled' : ''}; `
        + `device: ${peerSupportsDirect ? 'can go direct' : 'cannot go direct'} (${peerCaps.join(', ') || 'no capabilities'}); STUN servers ${stunServers.join(', ') || 'none'}`
        + (directPermitted ? '' : `; no direct attempt (${directFailure})`));

      let session: TunnelSession | null = null;
      if (directPermitted) {
        attempt = new DirectAttempt(this.options.platform, Roles.Initiator, sessionId, granted.grant, stunServers, {
          peerReflexive: peerReflexiveFor(e2eMethodOf(grant)),
          log,
        });
        const current = attempt;
        void this.waiter(this.candidates, sessionId).promise.then((blob) => current.setRemoteCandidates(blob), () => undefined);
        const blob = await attempt.gather();
        signaling.send('path.candidates', { sid: sessionId, blob: base64Encode(blob) });

        const path = await attempt.open(DIRECT_BUDGET_MS);
        if (path === null) {
          directFailure = attempt.failureReason();
          if (relayPermitted) {
            signaling.send('path.fallback', { sid: sessionId, reason: directFailure });
          }
        } else {
          // A path exists. From here on a failure is a failure of the session - falling back to
          // the relay would not make the peer more trustworthy.
          session = await TunnelSession.establish({
            ...common,
            path: path.stream,
            mode: ConnectionModes.Direct,
            transport: 'udp-kcp',
            peerAddress: path.peerAddress,
            localCandidatesHash: attempt.localCandidatesHash,
            remoteCandidatesHash: attempt.remoteCandidatesHash,
          });
        }
      }

      if (session === null) {
        if (!relayPermitted) {
          // Nothing else is allowed for this session: say so instead of using a path that was not asked for.
          throw new ConnectivitizerError(ErrorCodes.DirectUnavailable, `A direct connection could not be established (${directFailure}) and relaying is not permitted for this session.`);
        }
        const relay = await RelayPath.connect(this.options.platform, grant.relay!, granted.grant, Roles.Initiator);
        session = await TunnelSession.establish({ ...common, path: relay.stream, relay, mode: ConnectionModes.E2eRelay, transport: 'relay-ws', directFailureReason: directFailure });
      }

      this.sessions.set(sessionId, session);
      this.deviceLog(`session ${sessionId} opened to ${peerLabel} (${session.info.mode}, ${session.info.trust}${session.info.peerAddress ? `, peer at ${session.info.peerAddress}` : ''})`);
      log(`established: ${session.info.mode} over ${session.info.transport}${session.info.directFailureReason ? ` (direct failed: ${session.info.directFailureReason})` : ''}`);
      this.report({ sid: sessionId, state: 'established', mode: session.info.mode, trust: session.info.trust, directFailureReason: session.info.directFailureReason, transport: session.info.transport });
      void this.watch(session);
      void this.renewLeases(session);
      return session;
    } catch (error) {
      log(`failed: ${codeOf(error)} ${error instanceof Error ? error.message : String(error)}`);
      this.own.delete(sessionId);
      this.report({ sid: sessionId, state: 'failed', error: codeOf(error) });
      throw error;
    } finally {
      this.candidates.delete(sessionId);
      attempt?.close();
      this.device?.opened(sessionId);
    }
  }

  /**
   * The devices this application may open sessions to, with their names, whether they are
   * online and the services it may use: what an app shows its user to choose from.
   */
  async listDevices(): Promise<ReachableDevice[]> {
    const auth = this.options.auth;
    const token =
      'apiKey' in auth
        ? await this.api.credentialToken(auth.apiKey)
        : 'signIn' in auth
          ? await this.api.appToken(await auth.signIn.getAccessToken(), auth.signIn.workspaceId, auth.signIn.client)
          : await auth.getToken();
    return this.api.reachableDevices(token.accessToken);
  }

  /** Ends every session and the connection to the platform. */
  async close(): Promise<void> {
    if (this.closed) {
      return;
    }
    this.closed = true;
    this.stopSignal.resolve();
    await Promise.all([...this.sessions.values()].map((session) => session.close()));
    this.reports.stop();
    if (this.device) {
      // The connection is the device's.
      return;
    }
    // Give the end-of-session reports a moment to leave before the channel closes.
    await delay(50);
    this.signaling?.close();
  }

  /** @internal The sessions this client opened that are still running. */
  get openSessions(): ConnectionInfo[] {
    return [...this.sessions.values()].map((session) => session.info);
  }

  /** @internal True for a session this client asked for, from the moment the platform granted it until it has ended. */
  owns(sessionId: string): boolean {
    return this.own.has(sessionId);
  }

  /** @internal Ends every session this client opened. */
  async endAll(reason: string): Promise<void> {
    await Promise.all([...this.sessions.values()].map((session) => session.end(reason)));
  }

  /** @internal A device's connection was welcomed: what could not be reported before goes out now. */
  connectionEstablished(): void {
    this.reports.flush();
  }

  /** The shared key for a device: the one named like it, else the only one, else the one named "default". */
  private selectSharedKey(device: string): SharedKey | null {
    const lower = device.toLowerCase();
    return this.keys.find((key) => key.name.toLowerCase() === lower)
      ?? (this.keys.length === 1 ? this.keys[0] : this.keys.find((key) => key.name.toLowerCase() === 'default') ?? null);
  }

  /**
   * The end-to-end layers to ask for, best first. A pinned certificate of the device is the
   * strongest statement about who it is; without one, a key shared with it comes first.
   */
  private acceptableE2e(device: string, sharedKey: SharedKey | null): string[] {
    const certificates = this.options.certificates;
    if (!sharedKey) {
      return [E2eMethods.Tls13];
    }
    if (!certificates) {
      return [E2eMethods.SharedKey];
    }
    return certificates.hasPinFor(device) ? [E2eMethods.Tls13, E2eMethods.SharedKey] : [E2eMethods.SharedKey, E2eMethods.Tls13];
  }

  private waiter<T>(map: Map<string, Deferred<T>>, sessionId: string): Deferred<T> {
    let waiter = map.get(sessionId);
    if (!waiter) {
      waiter = new Deferred<T>();
      map.set(sessionId, waiter);
    }
    return waiter;
  }

  private ensureSignaling(): Promise<SignalingClient> {
    if (this.device) {
      return this.device.connected();
    }
    if (this.signaling?.isOpen) {
      return Promise.resolve(this.signaling);
    }
    this.connecting ??= this.openSignaling().finally(() => {
      this.connecting = null;
    });
    return this.connecting;
  }

  private async openSignaling(): Promise<SignalingClient> {
    const { auth, certificates, platform } = this.options;
    let token: TokenResponse;
    let announceCertificate = false;
    this.loginRefusal = null;
    try {
      if ('apiKey' in auth) {
        // A certificate is registered together with the token exchange, so only this way of signing in announces one.
        token = certificates
          ? await this.api.credentialToken(auth.apiKey, certificates.registration(auth.apiKey, Math.floor(Date.now() / 1000) + this.clockOffset))
          : await this.api.credentialToken(auth.apiKey);
        announceCertificate = !!certificates;
      } else if ('signIn' in auth) {
        token = await this.api.appToken(await auth.signIn.getAccessToken(), auth.signIn.workspaceId, auth.signIn.client);
      } else {
        token = await auth.getToken();
      }
    } catch (error) {
      this.loginRefusal = codeOf(error, '');
      throw error;
    }
    if (typeof token.serverTime === 'number') {
      this.clockOffset = token.serverTime - Math.floor(Date.now() / 1000);
    }

    const caps: string[] = [Capabilities.MuxYamux, Capabilities.PathRelayWs];
    if (announceCertificate) {
      caps.unshift(Capabilities.E2eTls13);
    }
    if (this.keys.length > 0) {
      caps.push(Capabilities.E2eSharedKey);
    }
    if (!this.options.disableDirect && platform.udp) {
      caps.push(Capabilities.PathUdpKcp);
    }
    const signaling = await SignalingClient.connect(platform, this.api.signalUrl, token.accessToken, {
      caps,
      fp: announceCertificate ? certificates!.fingerprint : undefined,
      platform: platform.description,
      ...libraryHello(platform),
    });
    if (typeof signaling.welcome.serverTime === 'number') {
      this.clockOffset = signaling.welcome.serverTime - Math.floor(Date.now() / 1000);
    }
    if (this.closed) {
      signaling.close();
      throw new ConnectivitizerError(ErrorCodes.SessionClosed, 'The client is closed.');
    }
    this.grants.applyWelcome(signaling.welcome.grantKeys);
    signaling.onMessage = (message) => this.onSignal(message);
    this.signaling = signaling;
    void signaling.closed.then((reason) => this.connectionLost(signaling, reason));
    const welcomed = this.welcomed;
    this.welcomed = new Deferred<void>();
    welcomed.resolve();
    this.reports.flush();
    return signaling;
  }

  /**
   * The application's connection to the platform is over. Its sessions are not: they run on until their leases run out,
   * they are closed or revoked. While any of them (or a report about one) needs the platform, the client reconnects as
   * protocol section 8.1 says - first after a random 1 to 5 s, then with the back-off.
   */
  private connectionLost(signaling: SignalingClient, reason: string): void {
    if (this.closed || this.signaling !== signaling) {
      return;
    }
    if (reason === ErrorCodes.CredentialRevoked) {
      // Revocation ends the sessions at once; whether the application may still log in, the next login says.
      void this.endAll(reason);
    }
    if (this.reconnecting || !this.needsConnection()) {
      return;
    }
    this.reconnecting = this.reconnect().finally(() => {
      this.reconnecting = null;
    });
  }

  private needsConnection(): boolean {
    return !this.closed && (this.sessions.size > 0 || this.reports.pending > 0);
  }

  private async reconnect(): Promise<void> {
    const backoff = new Backoff(this.options.timing?.random ?? Math.random);
    let wait = backoff.dropped();
    while (true) {
      await this.pause(wait);
      if (!this.needsConnection()) {
        return;
      }
      try {
        await this.ensureSignaling();
        return;
      } catch (error) {
        if (this.loginRefusal !== null && FINAL_LOGIN_CODES.includes(this.loginRefusal)) {
          // The login itself refused: retrying cannot help. Revocation ends the sessions; otherwise they run on until
          // their leases run out.
          if (this.loginRefusal !== ErrorCodes.Unauthenticated) {
            await this.endAll(this.loginRefusal);
          }
          return;
        }
        wait = backoff.failed(retryAfterOf(error));
      }
    }
  }

  /** Waits `ms`; returns early when the client is closed. */
  private async pause(ms: number): Promise<void> {
    const wait = this.options.timing?.wait;
    if (wait) {
      await Promise.race([wait(ms), this.stopSignal.promise]);
    } else {
      await settledWithin(this.stopSignal.promise, ms);
    }
  }

  /** @internal Takes a message from the signaling connection. A device passes on what concerns the sessions it opened. */
  onSignal(message: SignalEnvelope): void {
    const data = message.d ?? {};
    const sessionId = typeof data.sid === 'string' ? data.sid : null;
    switch (message.t) {
      case 'connect.answer':
        if (sessionId) {
          this.waiter(this.answers, sessionId).resolve({ accept: data.accept === true, error: typeof data.error === 'string' ? data.error : undefined });
        }
        break;
      case 'path.candidates':
        if (this.device && sessionId && !this.own.has(sessionId) && this.requesting === 0) {
          // The candidates of a session that was opened to the device.
          break;
        }
        if (sessionId && typeof data.blob === 'string') {
          try {
            this.waiter(this.candidates, sessionId).resolve(base64Decode(data.blob));
          } catch {
            // Not base64: as good as no candidates.
          }
        }
        break;
      case 'revoke': {
        const sids = Array.isArray(data.sids) ? (data.sids as string[]) : null;
        const reason = typeof data.reason === 'string' ? data.reason : ErrorCodes.SessionRevoked;
        for (const session of [...this.sessions.values()]) {
          if (sids === null || sids.includes(session.info.sessionId)) {
            void session.end(reason);
          }
        }
        break;
      }
      default:
        break;
    }
  }

  /** Tells the control plane when and why the session ended, with this endpoint's own traffic count. */
  private async watch(session: TunnelSession): Promise<void> {
    const reason = await session.completion;
    this.sessions.delete(session.info.sessionId);
    this.own.delete(session.info.sessionId);
    this.deviceLog(`session ${session.info.sessionId} ended (${reason})`);
    this.report({ sid: session.info.sessionId, state: 'ended', error: reason, bytesSent: session.bytesSent, bytesReceived: session.bytesReceived });
  }

  /**
   * Keeps a running session authorised by fetching a new grant well before the lease ends. While the control plane
   * cannot be reached it tries again with the back-off of protocol section 8.1 (each attempt may log in anew), not
   * every second.
   */
  private async renewLeases(session: TunnelSession): Promise<void> {
    const backoff = new Backoff(this.options.timing?.random ?? Math.random);
    let retryIn: number | null = null;
    while (!session.isEnded && !this.closed) {
      const remaining = session.leaseExpires - this.nowSeconds();
      const waitMs = retryIn ?? Math.max(remaining / 2, 1) * 1000;
      const wait = this.options.timing?.wait;
      // A renewal that failed tries again as soon as a new connection is welcomed (an application's own connection;
      // a device's calling half waits for the device's connection anyway).
      const wakeUp = retryIn !== null && !this.device ? [this.welcomed.promise.then(() => false)] : [];
      const ended = wait
        ? await Promise.race([wait(waitMs).then(() => false), session.completion.then(() => true), ...wakeUp])
        : await Promise.race([settledWithin(session.completion, waitMs), ...wakeUp]);
      if (ended || this.closed) {
        return;
      }
      try {
        const signaling = await this.ensureSignaling();
        const reply = await signaling.request('lease.request', { sid: session.info.sessionId }, ANSWER_TIMEOUT_MS);
        const token = reply.d?.grant;
        const renewed = reply.t === 'lease.grant' && typeof token === 'string'
          ? this.grants.validateKnown(token, false).grant ?? (await this.grants.validate(token, false)).grant
          : null;
        if (!renewed) {
          throw new ConnectivitizerError(ErrorCodes.GrantInvalid, 'The renewed grant could not be verified.');
        }
        await session.renewLease(token as string, renewed);
        backoff.reset();
        retryIn = null;
      } catch (error) {
        const code = codeOf(error, '');
        const gone: string[] = [ErrorCodes.CredentialRevoked, ErrorCodes.DeviceRevoked, ErrorCodes.Forbidden, ErrorCodes.ServiceDisabled, ErrorCodes.ServiceNotExposed, ErrorCodes.SessionClosed, ErrorCodes.NotFound];
        if (gone.includes(code)) {
          // Authorisation is gone: end the session now instead of letting it run to the end of its lease.
          await session.end(code === ErrorCodes.NotFound || code === ErrorCodes.SessionClosed ? ErrorCodes.SessionRevoked : code);
          return;
        }
        // Control plane unreachable, the connection lost, or RATE_LIMITED: keep trying - never before the delay the
        // control plane named - until the lease runs out by itself.
        retryIn = backoff.failed(retryAfterOf(error));
      }
    }
  }

  private deviceLog(message: string): void {
    try {
      this.device?.log(message);
    } catch {
      // Diagnostics must never break a session.
    }
  }

  /** Reports to the control plane; what cannot be sent now waits for the next connection (see {@link ReportQueue}). */
  private report(update: Record<string, unknown>): void {
    this.reports.add(update);
    if (this.reports.pending > 0 && !this.device && this.signaling && !this.signaling.isOpen) {
      // Lost while nothing else needed the connection: a report about a session is reason enough to come back.
      this.connectionLost(this.signaling, ErrorCodes.SignalingUnavailable);
    }
  }
}
