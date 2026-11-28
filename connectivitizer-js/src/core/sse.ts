import { concat, utf8Decode } from './bytes.js';
import type { TunnelResponse } from './http.js';

// Server-sent events (the `text/event-stream` format of the HTML standard) read from a response of a device service.
// `EventSource` cannot be used for a service behind a session: it always goes through the runtime's own network.

/** One event of a `text/event-stream` body. */
export interface ServerSentEvent {
  /** The `event:` field, `message` when the event named none. */
  event: string;
  /** The `data:` lines, joined with line breaks. */
  data: string;
  /** The last `id:` the stream set (it stays until the stream sets another), or an empty string. */
  id: string;
  /** The `retry:` field of this event, in milliseconds, when it had one. */
  retry?: number;
}

const LF = 0x0a;
const CR = 0x0d;

/**
 * The events of a `text/event-stream` response as they arrive, until the service ends the response.
 *
 * ```ts
 * const response = await session.fetch('api', '/events', { headers: { Accept: 'text/event-stream' }, timeoutMs: 60_000 });
 * for await (const event of serverSentEvents(response)) {
 *   console.log(event.event, event.data);
 * }
 * ```
 */
export async function* serverSentEvents(response: TunnelResponse): AsyncGenerator<ServerSentEvent> {
  let pending: Uint8Array = new Uint8Array(0);
  let skipLf = false;
  let first = true;
  let lastId = '';
  let event = '';
  let data: string[] = [];
  let retry: number | undefined;

  const take = (line: string): ServerSentEvent | null => {
    if (first) {
      first = false;
      if (line.charCodeAt(0) === 0xfeff) {
        line = line.slice(1);
      }
    }
    if (line === '') {
      const ready = data.length > 0 ? { event: event || 'message', data: data.join('\n'), id: lastId, ...(retry === undefined ? {} : { retry }) } : null;
      event = '';
      data = [];
      retry = undefined;
      return ready;
    }
    if (line.startsWith(':')) {
      return null;
    }
    const colon = line.indexOf(':');
    const field = colon < 0 ? line : line.slice(0, colon);
    let value = colon < 0 ? '' : line.slice(colon + 1);
    if (value.startsWith(' ')) {
      value = value.slice(1);
    }
    if (field === 'event') {
      event = value;
    } else if (field === 'data') {
      data.push(value);
    } else if (field === 'id' && !value.includes('\0')) {
      lastId = value;
    } else if (field === 'retry' && /^\d+$/.test(value)) {
      retry = Number(value);
    }
    return null;
  };

  for await (const chunk of response.chunks()) {
    const bytes = pending.length > 0 ? concat(pending, chunk) : chunk;
    let start = 0;
    for (let i = 0; i < bytes.length; i++) {
      const byte = bytes[i];
      if (skipLf) {
        skipLf = false;
        if (byte === LF) {
          start = i + 1;
          continue;
        }
      }
      if (byte === LF || byte === CR) {
        // Lines end at CR, LF or CR LF; splitting on bytes keeps characters cut between two chunks whole.
        const ready = take(utf8Decode(bytes.subarray(start, i)));
        start = i + 1;
        skipLf = byte === CR;
        if (ready) {
          yield ready;
        }
      }
    }
    pending = bytes.slice(start);
  }
  // An event that is not followed by a blank line before the end of the stream is not dispatched (as in EventSource).
}
