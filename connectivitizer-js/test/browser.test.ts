import assert from 'node:assert/strict';
import { test } from 'node:test';
import { browserPlatform, createClient, subprotocolsFor } from '../src/browser.js';
import { utf8Encode } from '../src/core/bytes.js';
import { TunnelResponse } from '../src/core/http.js';
import { serverSentEvents } from '../src/core/sse.js';

/** A WebSocket as a browser has it: protocols in the constructor, the one the server selected in `protocol`. */
class FakeWebSocket {
  static last: FakeWebSocket | null = null;
  binaryType = 'blob';
  protocol = '';
  sent: (string | ArrayBuffer)[] = [];
  onopen: ((event: unknown) => void) | null = null;
  onmessage: ((event: { data: unknown }) => void) | null = null;
  onerror: ((event: unknown) => void) | null = null;
  onclose: ((event: { code: number; reason: string }) => void) | null = null;

  constructor(
    readonly url: string,
    readonly protocols: string[],
  ) {
    FakeWebSocket.last = this;
  }

  send(data: string | ArrayBuffer): void {
    this.sent.push(data);
  }

  close(): void {
    this.onclose?.({ code: 1000, reason: '' });
  }
}

const platform = () => browserPlatform({ WebSocket: FakeWebSocket as never, fetch: (async () => new Response('{}')) as typeof fetch });

test('the token and the role travel as subprotocols, after the marker', () => {
  assert.deepEqual(subprotocolsFor({ Authorization: 'Bearer aaa.bbb.ccc', 'Cz-Role': 'initiator' }), ['cz.v1', 'cz.bearer.aaa.bbb.ccc', 'cz.role.initiator']);
  assert.deepEqual(subprotocolsFor({}), ['cz.v1']);
});

test('a header a browser cannot send is refused instead of being left out', () => {
  assert.throws(() => subprotocolsFor({ Authorization: 'Bearer x', 'Cz-Gateway-Secret': 's' }), /Cz-Gateway-Secret/);
  assert.throws(() => subprotocolsFor({ Authorization: 'Bearer a b' }), /subprotocol/);
});

test('a connection opens only when the server selected the marker, and keeps what arrives before the handler', async () => {
  const opening = platform().connectWebSocket('wss://relay.example/relay/v1/session', { Authorization: 'Bearer t.o.k', 'Cz-Role': 'initiator' });
  const socket = FakeWebSocket.last!;
  assert.deepEqual(socket.protocols, ['cz.v1', 'cz.bearer.t.o.k', 'cz.role.initiator']);
  socket.protocol = 'cz.v1';
  socket.onopen?.({});
  const connection = await opening;
  assert.equal(socket.binaryType, 'arraybuffer');

  socket.onmessage?.({ data: '{"t":"paired"}' });
  socket.onmessage?.({ data: new Uint8Array([1, 2, 3]).buffer });
  const received: (Uint8Array | string)[] = [];
  connection.onMessage = (data) => received.push(data);
  assert.equal(received[0], '{"t":"paired"}');
  assert.deepEqual(received[1], new Uint8Array([1, 2, 3]));

  // Exactly the bytes of the view, not the buffer behind it.
  const whole = new Uint8Array([9, 8, 7, 6]);
  connection.send(whole.subarray(1, 3));
  assert.deepEqual(new Uint8Array(socket.sent[0] as ArrayBuffer), new Uint8Array([8, 7]));

  let closed: [number, string] | null = null;
  socket.onclose?.({ code: 4400, reason: 'PATH_CLOSED' });
  connection.onClose = (code, reason) => {
    closed = [code, reason];
  };
  assert.deepEqual(closed, [4400, 'PATH_CLOSED']);
});

test('a server that selects no subprotocol is not taken for one that knows who called', async () => {
  const opening = platform().connectWebSocket('wss://old.example/v1/signal', { Authorization: 'Bearer x' });
  FakeWebSocket.last!.onopen?.({});
  await assert.rejects(opening, /subprotocols/);
});

test('a refused upgrade rejects the connection', async () => {
  const opening = platform().connectWebSocket('wss://relay.example/relay/v1/session', { Authorization: 'Bearer x' });
  FakeWebSocket.last!.onerror?.({});
  FakeWebSocket.last!.onclose?.({ code: 1006, reason: '' });
  await assert.rejects(opening, /failed/);
});

test('random bytes come from the system source, also beyond what one call of getRandomValues gives', () => {
  const bytes = platform().randomBytes(100_000);
  assert.equal(bytes.length, 100_000);
  assert.ok(bytes.subarray(70_000).some((byte) => byte !== 0));
});

test('a browser client needs a shared key and never goes direct', () => {
  assert.throws(() => createClient({ auth: { apiKey: 'czk_x' }, browser: { WebSocket: FakeWebSocket as never, fetch: globalThis.fetch } }), /shared key/);
});

function responseOf(...chunks: (string | Uint8Array)[]): TunnelResponse {
  return new TunnelResponse(200, 'OK', new Map([['content-type', 'text/event-stream']]), async function* () {
    for (const chunk of chunks) {
      yield typeof chunk === 'string' ? utf8Encode(chunk) : chunk;
    }
  });
}

test('server-sent events are read across chunk boundaries and every kind of line ending', async () => {
  const euro = utf8Encode('€');
  const events = [];
  for await (const event of serverSentEvents(responseOf(
    '﻿: a comment\n',
    'event: status\ndata: one\r\ndata: two\r',
    '\nid: 7\n\n',
    new Uint8Array([...utf8Encode('data: '), euro[0]]),
    new Uint8Array([euro[1], euro[2], 0x0a, 0x0a]),
    'retry: 3000\ndata:no space\n\n',
    'data: never finished',
  ))) {
    events.push(event);
  }
  assert.deepEqual(events, [
    { event: 'status', data: 'one\ntwo', id: '7' },
    { event: 'message', data: '€', id: '7' },
    { event: 'message', data: 'no space', id: '7', retry: 3000 },
  ]);
});
