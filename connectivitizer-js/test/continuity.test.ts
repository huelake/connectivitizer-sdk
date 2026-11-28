import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, sign as nodeSign } from 'node:crypto';
import { test } from 'node:test';
import { ConnectivitizerAgent } from '../src/core/agent.js';
import { GrantVerifier, PlatformApi } from '../src/core/api.js';
import { ConnectivitizerClient } from '../src/core/client.js';
import { ConnectivitizerError, ErrorCodes } from '../src/core/errors.js';
import { linkWith } from '../src/core/link.js';
import { generateSharedKey } from '../src/core/noise.js';
import type { HttpResponse, Platform, WebSocketConnection } from '../src/core/platform.js';
import type { SignalEnvelope, SignalingClient } from '../src/core/signaling.js';
import { memoryPair } from './support.js';

// Key rotation (protocol section 11.6), RATE_LIMITED (sections 8 and 9) and sessions that outlive their signaling
// connection (section 8), against a scripted control plane.

const sharedKey = generateSharedKey((length) => new Uint8Array(randomBytes(length)));
const nowSeconds = (): number => Math.floor(Date.now() / 1000);
const tick = (): Promise<void> => new Promise((resolve) => setImmediate(resolve));
const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));
const b64url = (data: Buffer | string): string => Buffer.from(data).toString('base64url');

/** A signing key of the control plane, and grants signed with it. */
function signingKey(kid: string) {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  return {
    kid,
    jwk: { kty: 'EC', crv: 'P-256', kid, use: 'sig', alg: 'ES256', x: jwk.x, y: jwk.y },
    grant(sid: string, extra: Record<string, unknown> = {}): string {
      const iat = nowSeconds();
      const payload = { iss: 'cz', aud: ['cz-agent', 'cz-relay'], jti: sid, ws: 'ws-1', ini: { type: 'credential', id: 'app-1' }, dev: { type: 'device', id: 'dev-lamp' },
        svc: ['api'], modes: ['e2e-relay'], e2e: 'shared-key', relay: 'wss://relay.example/relay/v1/session', iat, exp: iat + 60, lease: 120, ...extra };
      const input = `${b64url(JSON.stringify({ alg: 'ES256', typ: 'JWT', kid }))}.${b64url(JSON.stringify(payload))}`;
      return `${input}.${b64url(nodeSign('sha256', Buffer.from(input), { key: privateKey, dsaEncoding: 'ieee-p1363' }))}`;
    },
  };
}

const ok = (body: unknown): HttpResponse => ({ status: 200, text: async () => JSON.stringify(body) });
const rejectsWith = (work: Promise<unknown>, code: string): Promise<void> =>
  assert.rejects(work, (error: unknown) => error instanceof ConnectivitizerError && error.code === code);

test('grant keys: a welcome withdraws keys, names new ones, and fetched documents replace what is cached', async () => {
  const k1 = signingKey('k1');
  const k2 = signingKey('k2');
  const k3 = signingKey('k3');
  let document: unknown = { keys: [k1.jwk] };
  let refuse: number | null = null;
  let fetches = 0;
  const platform = {
    fetch: async (url: string) => {
      assert.ok(url.endsWith('.well-known/jwks.json'));
      fetches++;
      if (refuse !== null) {
        return { status: 429, text: async () => '', header: (name: string) => (name.toLowerCase() === 'retry-after' ? String(refuse) : null) };
      }
      return ok(document);
    },
  } as unknown as Platform;
  let clock = 0;
  const verifier = new GrantVerifier(new PlatformApi('https://api.example/', platform), nowSeconds, () => clock);
  const valid = async (token: string) => (await verifier.validate(token, false)).grant !== undefined;

  assert.equal(await valid(k1.grant('s1')), true);
  assert.equal(fetches, 1);

  // A welcome names a key not known yet: fetched, but not twice within 30 s.
  document = { keys: [k1.jwk, k2.jwk] };
  clock = 1_000;
  verifier.applyWelcome(['k1', 'k2']);
  await tick();
  assert.equal(fetches, 1);
  assert.equal(await valid(k2.grant('s2')), false);
  assert.equal(fetches, 1);
  clock = 31_000;
  verifier.applyWelcome(['k1', 'k2']);
  await tick();
  assert.equal(fetches, 2);
  assert.deepEqual(verifier.keyIds.sort(), ['k1', 'k2']);

  // The next welcome no longer names k1: a renewal signed with it is refused, also after the document (which still
  // lists k1) was fetched again.
  verifier.applyWelcome(['k2']);
  assert.equal(verifier.validateKnown(k1.grant('s1'), false).error, ErrorCodes.GrantInvalid);
  clock = 62_000;
  assert.equal(await valid(k1.grant('s1')), false);
  assert.equal(fetches, 3);
  assert.deepEqual(verifier.keyIds, ['k2']);

  // A document without a usable key changes nothing.
  document = { keys: [{ kty: 'EC', crv: 'P-256', kid: 'broken', x: 'AAAA', y: 'AAAA' }] };
  clock = 93_000;
  assert.equal(await valid(k3.grant('s3')), false);
  assert.equal(fetches, 4);
  assert.equal(await valid(k2.grant('s2')), true);

  // A key published after the welcome is taken; the one the document no longer lists is forgotten.
  document = { keys: [k3.jwk] };
  clock = 124_000;
  assert.equal(await valid(k3.grant('s3')), true);
  assert.equal(fetches, 5);
  assert.equal(await valid(k2.grant('s2')), false);
  assert.deepEqual(verifier.keyIds, ['k3']);

  // 429 on the document: not asked for again before Retry-After, even when 30 s have passed.
  refuse = 120;
  clock = 155_000;
  const k4 = signingKey('k4');
  assert.equal(await valid(k4.grant('s4')), false);
  assert.equal(fetches, 6);
  refuse = null;
  document = { keys: [k3.jwk, k4.jwk] };
  clock = 190_000;
  assert.equal(await valid(k4.grant('s4')), false);
  assert.equal(fetches, 6);
  clock = 276_000;
  assert.equal(await valid(k4.grant('s4')), true);
  assert.equal(fetches, 7);
});

test('grant keys: a fresh endpoint takes only the keys its welcome named', async () => {
  const k1 = signingKey('k1');
  const k2 = signingKey('k2');
  const platform = { fetch: async () => ok({ keys: [k1.jwk, k2.jwk] }) } as unknown as Platform;
  const verifier = new GrantVerifier(new PlatformApi('https://api.example/', platform), nowSeconds, () => 0);
  verifier.applyWelcome(['k2']);
  await tick();
  assert.deepEqual(verifier.keyIds, ['k2']);
});

/** One scripted signaling connection: welcomes the endpoint, keeps what it sends, and lets the test answer or drop it. */
class FakeSignal {
  readonly received: SignalEnvelope[] = [];
  private arrived: (() => void) | null = null;
  readonly connection: WebSocketConnection;

  constructor(welcome: Record<string, unknown>) {
    const socket: WebSocketConnection = {
      onMessage: null,
      onClose: null,
      send: (data) => {
        const envelope = JSON.parse(data as string) as SignalEnvelope;
        if (envelope.t === 'hello') {
          queueMicrotask(() => socket.onMessage?.(JSON.stringify({ t: 'welcome', re: envelope.id, d: welcome })));
          return;
        }
        if (envelope.t === 'ping') {
          return;
        }
        this.received.push(envelope);
        this.arrived?.();
      },
      close: () => undefined,
    };
    this.connection = socket;
  }

  push(envelope: SignalEnvelope): void {
    this.connection.onMessage?.(JSON.stringify(envelope));
  }

  /** The connection is lost (or closed by the control plane with `reason`). */
  drop(reason = ''): void {
    this.connection.onClose?.(1006, reason);
  }

  sent(type: string): SignalEnvelope[] {
    return this.received.filter((envelope) => envelope.t === type);
  }

  async next(type: string): Promise<SignalEnvelope> {
    while (true) {
      const index = this.received.findIndex((envelope) => envelope.t === type);
      if (index >= 0) {
        return this.received.splice(index, 1)[0];
      }
      await new Promise<void>((resolve) => {
        this.arrived = resolve;
      });
    }
  }
}

/** The control plane of an application or a device: logins, the keys document and signaling connections. */
function controlPlane(keys: { jwk: unknown }[], grantKeys: string[], endpoint: 'credential' | 'device' = 'credential') {
  const sockets: FakeSignal[] = [];
  let socketArrived: (() => void) | null = null;
  const id = endpoint === 'device' ? 'dev-bell' : 'app-1';
  const platform: Platform = {
    randomBytes: (length) => new Uint8Array(randomBytes(length)),
    fetch: async (url) => {
      if (url.endsWith('/token')) {
        return ok({ accessToken: `token-${sockets.length}`, expiresIn: 600, endpointType: endpoint, endpointId: id, workspaceId: 'ws-1', serverTime: nowSeconds(), slug: 'bell' });
      }
      if (url.endsWith('.well-known/jwks.json')) {
        return ok({ keys: keys.map((key) => key.jwk) });
      }
      return { status: 404, text: async () => '{"error":"NOT_FOUND"}' };
    },
    connectWebSocket: async () => {
      const socket = new FakeSignal({ endpointType: endpoint, endpointId: id, workspaceId: 'ws-1', serverTime: nowSeconds(), grantKeys });
      sockets.push(socket);
      socketArrived?.();
      return socket.connection;
    },
    connectTcp: async () => memoryPair()[0],
  };
  return {
    platform,
    sockets,
    get latest(): FakeSignal {
      return sockets[sockets.length - 1];
    },
    async socket(count: number): Promise<FakeSignal> {
      while (sockets.length < count) {
        await new Promise<void>((resolve) => {
          socketArrived = resolve;
        });
      }
      await tick();
      return sockets[count - 1];
    },
  };
}

/** Waits the SDK asks for, released by the test. */
function waits() {
  const pending: { ms: number; release: () => void }[] = [];
  const asked: number[] = [];
  let changed: (() => void) | null = null;
  return {
    asked,
    wait: (ms: number): Promise<void> => new Promise<void>((resolve) => {
      asked.push(ms);
      pending.push({ ms, release: resolve });
      changed?.();
    }),
    /** Ends the oldest pending wait of `ms` milliseconds (give or take a second), once the SDK asked for it. */
    async release(ms: number): Promise<void> {
      while (true) {
        const index = pending.findIndex((entry) => Math.abs(entry.ms - ms) <= 1_000);
        if (index >= 0) {
          pending.splice(index, 1)[0].release();
          await tick();
          return;
        }
        await new Promise<void>((resolve) => {
          changed = resolve;
        });
      }
    },
  };
}

/** As much of a running session as its owner touches; the lease and the end are the test's. */
function fakeSession(sessionId: string, leaseSeconds = 120) {
  let resolveCompletion!: (reason: string) => void;
  const renewals: string[] = [];
  const session = {
    info: { sessionId, mode: 'e2e-relay', transport: 'relay-ws', trust: 'shared-key' },
    leaseExpires: nowSeconds() + leaseSeconds,
    isEnded: false,
    endReason: null as string | null,
    bytesSent: 3,
    bytesReceived: 4,
    renewals,
    completion: new Promise<string>((resolve) => {
      resolveCompletion = resolve;
    }),
    async renewLease(token: string): Promise<void> {
      renewals.push(token);
      session.leaseExpires = nowSeconds() + leaseSeconds;
    },
    async end(reason: string = ErrorCodes.SessionClosed): Promise<void> {
      if (!session.isEnded) {
        session.isEnded = true;
        session.endReason = reason;
        resolveCompletion(reason);
      }
    },
    close(): Promise<void> {
      return session.end(ErrorCodes.SessionClosed);
    },
  };
  return session;
}

type FakeSession = ReturnType<typeof fakeSession>;

/** Hands a running session to a client, as `connect` does once the session is established. */
function adopt(client: ConnectivitizerClient, session: FakeSession): void {
  const inner = client as unknown as { sessions: Map<string, unknown>; own: Set<string>; watch(s: unknown): Promise<void>; renewLeases(s: unknown): Promise<void> };
  inner.sessions.set(session.info.sessionId, session);
  inner.own.add(session.info.sessionId);
  void inner.watch(session);
  void inner.renewLeases(session);
}

function application(platform: Platform, wait: (ms: number) => Promise<void>): ConnectivitizerClient {
  return new ConnectivitizerClient({ apiUrl: 'https://api.example/', auth: { apiKey: 'czk_x' }, sharedKey, platform, timing: { random: () => 0, wait } });
}

const connectSignaling = (client: ConnectivitizerClient): Promise<unknown> => (client as unknown as { ensureSignaling(): Promise<unknown> }).ensureSignaling();

test('an application keeps its session when its connection drops, reconnects, and renews over the new connection', async () => {
  const k1 = signingKey('k1');
  const server = controlPlane([k1], ['k1']);
  const timing = waits();
  const client = application(server.platform, timing.wait);
  await connectSignaling(client);
  const first = server.latest;

  const session = fakeSession('s-1');
  adopt(client, session);
  assert.equal(timing.asked.length, 1);
  assert.ok(Math.abs(timing.asked[0] - 60_000) <= 1_000); // the renewal waits for half the lease

  // The connection drops: the session stays, the client comes back after 1 to 5 s (1 s with this random source).
  first.drop();
  await tick();
  assert.equal(session.isEnded, false);
  await timing.release(1_000);
  const second = await server.socket(2);
  assert.equal(session.isEnded, false);

  // The renewal goes over the new connection, and its grant is verified with the keys the welcome named.
  await timing.release(60_000);
  const request = await second.next('lease.request');
  assert.deepEqual(request.d, { sid: 's-1' });
  second.push({ t: 'lease.grant', re: request.id, d: { sid: 's-1', grant: k1.grant('s-1') } });
  await tick();
  await tick();
  assert.equal(session.renewals.length, 1);
  assert.deepEqual(first.sent('lease.request'), []);

  // The session ends while the connection is lost: the report goes out over the next connection.
  second.drop();
  await tick();
  await session.end(ErrorCodes.SessionClosed);
  await tick();
  await timing.release(1_000);
  const third = await server.socket(3);
  const report = await third.next('session.update');
  assert.deepEqual(report.d, { sid: 's-1', state: 'ended', error: ErrorCodes.SessionClosed, bytesSent: 3, bytesReceived: 4 });
  assert.deepEqual(second.sent('session.update'), []);

  await client.close();
});

test('a renewal signed with a key the latest welcome left out is refused', async () => {
  const k1 = signingKey('k1');
  const k2 = signingKey('k2');
  // The document still lists k1; the welcome names only k2.
  const server = controlPlane([k1, k2], ['k2']);
  const timing = waits();
  const client = application(server.platform, timing.wait);
  const verifier = (client as unknown as { grants: GrantVerifier }).grants;
  await connectSignaling(client);
  await tick();
  assert.deepEqual(verifier.keyIds, ['k2']);

  const session = fakeSession('s-1');
  adopt(client, session);
  await timing.release(60_000);
  const request = await server.latest.next('lease.request');
  server.latest.push({ t: 'lease.grant', re: request.id, d: { sid: 's-1', grant: k1.grant('s-1') } });
  await tick();
  await tick();
  assert.deepEqual(session.renewals, []);
  assert.equal(session.isEnded, false); // refused, and tried again with the back-off until the lease runs out

  await client.close();
});

test('RATE_LIMITED on lease.request: the renewal is sent again after the delay, not before', async () => {
  const k1 = signingKey('k1');
  const server = controlPlane([k1], ['k1']);
  // The retry waits for real, so that the delay of the control plane really passes.
  const asked: number[] = [];
  const client = application(server.platform, async (ms) => {
    asked.push(ms);
    if (asked.length === 2) {
      await sleep(ms + 5);
    } else if (asked.length > 2) {
      await new Promise<void>(() => undefined);
    }
  });
  await connectSignaling(client);
  const session = fakeSession('s-1');
  adopt(client, session);

  const request = await server.latest.next('lease.request');
  const refusedAt = Date.now();
  server.latest.push({ t: 'error', re: request.id, d: { code: ErrorCodes.RateLimited, message: 'slow down', retryAfter: 1 } });
  const again = await server.latest.next('lease.request');
  assert.ok(Date.now() - refusedAt >= 1_000);
  assert.equal(asked[1], 1_000); // retryAfter in seconds; no random part with this random source
  server.latest.push({ t: 'lease.grant', re: again.id, d: { sid: 's-1', grant: k1.grant('s-1') } });
  await tick();
  await tick();
  assert.equal(session.renewals.length, 1);
  assert.equal(session.isEnded, false);

  await client.close();
});

test('RATE_LIMITED on connect.request reaches the application with the delay, and is not sent again before it', async () => {
  const server = controlPlane([], []);
  const client = application(server.platform, async () => undefined);
  const connecting = client.connect('lamp', ['api']);
  const request = await (await server.socket(1)).next('connect.request');
  server.latest.push({ t: 'error', re: request.id, d: { code: ErrorCodes.RateLimited, message: 'slow down', retryAfter: 30 } });
  await assert.rejects(connecting, (error: unknown) => error instanceof ConnectivitizerError && error.code === ErrorCodes.RateLimited && error.retryAfter === 30);

  await assert.rejects(client.connect('lamp', ['api']), (error: unknown) =>
    error instanceof ConnectivitizerError && error.code === ErrorCodes.RateLimited && error.retryAfter !== undefined && error.retryAfter > 0 && error.retryAfter <= 30);
  assert.deepEqual(server.latest.sent('connect.request'), []);
  await client.close();
});

test('RATE_LIMITED on reports: they are held back for the delay and then sent once', async () => {
  const server = controlPlane([], []);
  const timing = waits();
  const client = application(server.platform, timing.wait);
  await connectSignaling(client);
  const session = fakeSession('s-1');
  adopt(client, session);

  server.latest.push({ t: 'error', d: { code: ErrorCodes.RateLimited, retryAfter: 0.3 } });
  await session.end(ErrorCodes.SessionClosed);
  await tick();
  assert.deepEqual(server.latest.sent('session.update'), []);
  await sleep(400);
  assert.deepEqual(server.latest.sent('session.update').map((update) => update.d?.state), ['ended']);
  await sleep(50);
  assert.equal(server.latest.sent('session.update').length, 1);
  await client.close();
});

test('a revocation still ends an application\'s sessions at once', async () => {
  const server = controlPlane([], []);
  const timing = waits();
  const client = application(server.platform, timing.wait);
  await connectSignaling(client);
  const revoked = fakeSession('s-1');
  const kept = fakeSession('s-2');
  adopt(client, revoked);
  adopt(client, kept);
  server.latest.push({ t: 'revoke', d: { reason: ErrorCodes.SessionRevoked, sids: ['s-1'] } });
  await tick();
  assert.equal(revoked.endReason, ErrorCodes.SessionRevoked);
  assert.equal(kept.isEnded, false);

  // Closed because the credential was revoked: every session ends.
  server.latest.drop(ErrorCodes.CredentialRevoked);
  await tick();
  assert.equal(kept.endReason, ErrorCodes.CredentialRevoked);
  await client.close();
});

test('RATE_LIMITED names the type it holds back: other messages go on', async () => {
  const server = controlPlane([], []);
  const timing = waits();
  const client = application(server.platform, timing.wait);
  const signaling = (await connectSignaling(client)) as SignalingClient;
  const session = fakeSession('s-1');
  adopt(client, session);

  server.latest.push({ t: 'error', d: { code: ErrorCodes.RateLimited, retryAfter: 30, type: 'lease.request' } });
  await tick();
  assert.ok(signaling.heldBackFor('lease.request') > 29_000);
  assert.equal(signaling.heldBackFor('session.update'), 0);
  await session.end(ErrorCodes.SessionClosed);
  await tick();
  assert.deepEqual(server.latest.sent('session.update').map((update) => update.d?.state), ['ended']);
  await client.close();
});

test('a device keeps its sessions when its connection drops, reports over the new one, and shares its keys with its calling half', async () => {
  const k1 = signingKey('k1');
  const server = controlPlane([k1], ['k1'], 'device');
  const timing = waits();
  const agent = new ConnectivitizerAgent({
    apiUrl: 'https://api.example/',
    deviceKey: 'czd_x',
    name: 'bell',
    sharedKey,
    services: { api: '127.0.0.1:8080' },
    platform: server.platform,
    timing: { random: () => 0, wait: timing.wait },
  });
  const inner = agent as unknown as { sessions: Map<string, unknown>; watch(s: unknown): Promise<void>; grants: GrantVerifier; caller: { grants: GrantVerifier } };
  assert.equal(inner.caller.grants, inner.grants);

  const running = agent.run();
  await agent.waitUntilConnected();
  await tick();
  assert.deepEqual(inner.grants.keyIds, ['k1']); // the welcome named a key it did not know: fetched

  const session = fakeSession('in-1');
  inner.sessions.set('in-1', session);
  void inner.watch(session);

  server.latest.drop();
  await tick();
  assert.equal(session.isEnded, false);
  assert.equal(agent.openSessions.length, 1);
  await session.end(ErrorCodes.LeaseExpired);
  await tick();
  await timing.release(1_000); // after a connection that had been welcomed: 1 to 5 s
  const second = await server.socket(2);
  const report = await second.next('session.update');
  assert.equal(report.d?.sid, 'in-1');
  assert.equal(report.d?.state, 'ended');

  // A connection closed because the credential was revoked ends the sessions at once.
  const other = fakeSession('in-2');
  inner.sessions.set('in-2', other);
  void inner.watch(other);
  second.drop(ErrorCodes.CredentialRevoked);
  await tick();
  await tick();
  assert.equal(other.endReason, ErrorCodes.CredentialRevoked);

  await agent.stop();
  await running;
});

test('linking: RATE_LIMITED on a poll waits as long as the API said and goes on', async () => {
  const polls: number[] = [];
  const platform = {
    fetch: async (url: string) => {
      if (url.endsWith('v1/auth/link')) {
        return ok({ userCode: 'KQTR-7MPL', deviceCode: 'secret', verificationUrl: 'https://web/link', verificationUrlComplete: 'https://web/link?code=KQTR-7MPL', expiresIn: 60, interval: 1 });
      }
      polls.push(Date.now());
      if (polls.length === 1) {
        return { status: 429, text: async () => '', header: (name: string) => (name.toLowerCase() === 'retry-after' ? '2' : null) };
      }
      return ok({ status: 'approved', apiKey: 'czk_linked', workspaceId: 'ws-1', workspaceName: 'Home', credentialId: 'c-1', client: 'Lamp app' });
    },
  } as unknown as Platform;
  const linked = await linkWith(platform, { apiUrl: 'https://api.example/', client: 'Lamp app', onPrompt: () => undefined });
  assert.equal(linked.apiKey, 'czk_linked');
  assert.equal(polls.length, 2);
  assert.ok(polls[1] - polls[0] >= 1_990);
});

test('api: 429 without a code of its own is RATE_LIMITED, with the delay', async () => {
  const platform = { fetch: async () => ({ status: 429, text: async () => '', header: () => '7' }) } as unknown as Platform;
  await rejectsWith(new PlatformApi('https://api.example/', platform).credentialToken('czk_x'), ErrorCodes.RateLimited);
  await assert.rejects(new PlatformApi('https://api.example/', platform).credentialToken('czk_x'), (error: unknown) => (error as ConnectivitizerError).retryAfter === 7);
});
