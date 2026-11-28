import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { ConnectivitizerAgent } from '../src/core/agent.js';
import { ConnectivitizerError, ErrorCodes } from '../src/core/errors.js';
import { generateSharedKey } from '../src/core/noise.js';
import type { Platform, WebSocketConnection } from '../src/core/platform.js';
import { Backoff, parseRetryAfter } from '../src/core/reconnect.js';
import type { SignalEnvelope } from '../src/core/signaling.js';
import { SDK_VERSION } from '../src/core/version.js';
import { memoryPair } from './support.js';

// Reconnecting (protocol section 8.1), against a scripted control plane: what the device waits after each outcome.

const sharedKey = generateSharedKey((length) => new Uint8Array(randomBytes(length)));

test('the back-off doubles up to 5 minutes, waits half to whole, and takes a longer delay of the control plane', () => {
  const low = new Backoff(() => 0);
  assert.deepEqual(
    Array.from({ length: 11 }, () => low.failed()),
    [500, 1000, 2000, 4000, 8000, 16_000, 32_000, 64_000, 128_000, 150_000, 150_000],
  );
  const high = new Backoff(() => 0.999_999);
  assert.ok(Math.abs(high.failed() - 1000) < 1);
  // retryAfter in seconds, plus up to 25 %; the back-off doubles as well.
  assert.ok(Math.abs(high.failed(20) - 25_000) < 1);
  assert.equal(high.value, 4000);
  // A shorter delay than the back-off changes nothing.
  assert.equal(new Backoff(() => 0).failed(0.1), 500);
  high.reset();
  assert.equal(high.value, 1000);
  assert.ok(Math.abs(high.dropped() - 5000) < 1);
  assert.ok(Math.abs(high.conflict() - 30_000) < 1);
  assert.equal(new Backoff(() => 0).conflict(), 15_000);
  assert.equal(new Backoff(() => 0).dropped(), 1000);
  // A lost connection doubles the back-off too, up to 5 minutes like every other failure.
  const lost = new Backoff(() => 0);
  Array.from({ length: 10 }, () => lost.dropped());
  assert.equal(lost.value, 300_000);
  assert.equal(parseRetryAfter('42'), 42);
  assert.equal(parseRetryAfter(new Date(Date.now() + 30_000).toUTCString()) !== undefined, true);
  assert.equal(parseRetryAfter('soon'), undefined);
});

/** What the scripted control plane does with one attempt. */
type Step =
  | { login: number; body: string }
  | { socket: 'refused'; code: string }
  | { hello: 'error'; code: string; retryAfter?: number; minProtocol?: number }
  | { hello: 'welcome'; thenClose?: string };

function scriptedPlatform(steps: Step[]) {
  const logins: string[] = [];
  const hellos: Record<string, unknown>[] = [];
  const bearers: string[] = [];
  let attempt = -1;
  const token = (n: number) => JSON.stringify({ accessToken: `token-${n}`, expiresIn: 600, endpointType: 'device', endpointId: 'dev-1', workspaceId: 'ws-1', slug: 'bell' });

  const platform: Platform = {
    randomBytes: (length) => new Uint8Array(randomBytes(length)),
    fetch: async (url) => {
      assert.ok(url.endsWith('v1/auth/device-key/token'));
      attempt++;
      logins.push(url);
      const step = steps[attempt];
      if (step && 'login' in step) {
        return { status: step.login, text: async () => step.body };
      }
      return { status: 200, text: async () => token(attempt) };
    },
    connectWebSocket: async (_url, headers) => {
      bearers.push(headers.Authorization);
      const step = steps[attempt];
      if (step && 'socket' in step) {
        throw new ConnectivitizerError(step.code, 'refused');
      }
      const socket: WebSocketConnection = {
        onMessage: null,
        onClose: null,
        send: (data) => {
          const envelope = JSON.parse(data as string) as SignalEnvelope;
          if (envelope.t !== 'hello') {
            return;
          }
          hellos.push(envelope.d ?? {});
          setImmediate(() => {
            if (step && 'hello' in step && step.hello === 'error') {
              socket.onMessage?.(JSON.stringify({ t: 'error', re: envelope.id, d: { code: step.code, message: 'no', retryAfter: step.retryAfter, minProtocol: step.minProtocol } }));
              socket.onClose?.(4401, step.code);
              return;
            }
            socket.onMessage?.(JSON.stringify({ t: 'welcome', re: envelope.id, d: { endpointType: 'device', endpointId: 'dev-1', workspaceId: 'ws-1' } }));
            const close = step && 'hello' in step ? step.thenClose : undefined;
            if (close) {
              setImmediate(() => socket.onClose?.(4401, close));
            }
          });
        },
        close: () => undefined,
      };
      return socket;
    },
    connectTcp: async () => memoryPair()[0],
  };
  return { platform, logins, hellos, bearers };
}

test('a device backs off on every attempt that is not welcomed, and gives up only when the login refuses it', async () => {
  const server = scriptedPlatform([
    { hello: 'error', code: ErrorCodes.SignalingUnavailable }, // back-off 1 s: waits 0.5 s
    { hello: 'error', code: ErrorCodes.SignalingUnavailable, retryAfter: 20 }, // back-off 2 s, but the control plane says 20 s
    { socket: 'refused', code: ErrorCodes.Unauthenticated }, // the token is not taken: log in again, back-off 4 s
    { hello: 'error', code: ErrorCodes.Unauthenticated }, // the same in reply to hello, back-off 8 s
    { hello: 'welcome', thenClose: ErrorCodes.Conflict }, // welcomed (back-off 1 s again), then taken over: 15 to 30 s
    { hello: 'welcome', thenClose: ErrorCodes.SignalingUnavailable }, // dropped after welcome: 1 to 5 s
    { login: 401, body: '{"error":"UNAUTHENTICATED"}' }, // the login itself refuses the key: over
  ]);
  const waits: number[] = [];
  const log: string[] = [];
  const agent = new ConnectivitizerAgent({
    apiUrl: 'https://api.example/',
    deviceKey: 'czd_x',
    name: 'bell',
    sharedKey,
    services: { api: '127.0.0.1:8080' },
    agentVersion: '7.1.0',
    platform: server.platform,
    log: (line) => log.push(line),
    timing: {
      random: () => 0,
      wait: async (ms) => {
        waits.push(ms);
      },
    },
  });

  await assert.rejects(agent.run(), (error: unknown) => error instanceof ConnectivitizerError && error.code === ErrorCodes.Unauthenticated);
  // The start wait of a device (0 to 1 s) is 0 here, so it is not waited at all.
  assert.deepEqual(waits, [500, 20_000, 2000, 4000, 15_000, 1000]);
  assert.equal(server.logins.length, 7);
  // Every attempt used the token of its own login: the refused one was not offered again.
  assert.deepEqual(server.bearers, [0, 1, 2, 3, 4, 5].map((n) => `Bearer token-${n}`));
  assert.ok(log.some((line) => line.includes('the platform does not accept this device (UNAUTHENTICATED)')));

  const hello = server.hellos[0];
  assert.equal(hello.sdk, 'js');
  assert.equal(hello.sdkVersion, SDK_VERSION);
  assert.equal(hello.protocol, 1);
  assert.equal(hello.agentVersion, '7.1.0');
});

test('a device whose library is too old stops for good and says which revision the platform needs', async () => {
  const server = scriptedPlatform([{ hello: 'error', code: ErrorCodes.ProtocolUnsupported, minProtocol: 2 }]);
  const waits: number[] = [];
  const log: string[] = [];
  const agent = new ConnectivitizerAgent({
    apiUrl: 'https://api.example/',
    deviceKey: 'czd_x',
    name: 'bell',
    sharedKey,
    services: {},
    platform: server.platform,
    log: (line) => log.push(line),
    timing: { random: () => 0, wait: async (ms) => void waits.push(ms) },
  });

  await assert.rejects(
    agent.run(),
    (error: unknown) => error instanceof ConnectivitizerError && error.code === ErrorCodes.ProtocolUnsupported && error.minProtocol === 2,
  );
  assert.equal(server.logins.length, 1);
  assert.deepEqual(waits, []);
  assert.ok(log.some((line) => line.includes('needs a newer library (protocol revision 2)')));
});

test('a device closed with DEVICE_REVOKED stops reconnecting', async () => {
  const server = scriptedPlatform([{ hello: 'welcome', thenClose: ErrorCodes.DeviceRevoked }]);
  const waits: number[] = [];
  const agent = new ConnectivitizerAgent({
    apiUrl: 'https://api.example/',
    deviceKey: 'czd_x',
    name: 'bell',
    sharedKey,
    services: {},
    platform: server.platform,
    timing: { random: () => 0.5, wait: async (ms) => void waits.push(ms) },
  });
  await assert.rejects(agent.run(), (error: unknown) => error instanceof ConnectivitizerError && error.code === ErrorCodes.DeviceRevoked);
  assert.deepEqual(waits, [500]); // only the start wait of a device
  assert.equal(server.logins.length, 1);
});
