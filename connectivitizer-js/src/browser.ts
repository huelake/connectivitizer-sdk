// The browser entry point: a calling application in a web page or a WebView, with nothing but the standard browser APIs
// (fetch, WebSocket, crypto.getRandomValues). A backup for places where nothing else runs: every session goes through
// the relay (a browser has no UDP or TCP), and only a shared key can be used (a browser cannot run TLS over a stream of
// its own). Where a Node.js program, `cz connect` or a native app can be used instead, use that.

import { type ClientOptions, ConnectivitizerClient } from './core/client.js';
import { ConnectivitizerError, ErrorCodes } from './core/errors.js';
import { type LinkedApp, type LinkOptions, linkWith } from './core/link.js';
import { generateSharedKey } from './core/noise.js';
import type { HttpResponse, Platform, WebSocketConnection } from './core/platform.js';

export * from './core/index.js';

/** The subprotocols that carry what a browser's WebSocket cannot send as headers (protocol sections 3.1 and 8). */
export const WebSocketCredentials = {
  protocol: 'cz.v1',
  bearerPrefix: 'cz.bearer.',
  rolePrefix: 'cz.role.',
} as const;

/** The parts of the browser's WebSocket the adapter uses. */
interface BrowserWebSocket {
  binaryType: string;
  readonly protocol: string;
  onopen: ((event: unknown) => void) | null;
  onmessage: ((event: { data: unknown }) => void) | null;
  onerror: ((event: unknown) => void) | null;
  onclose: ((event: { code: number; reason: string }) => void) | null;
  send(data: string | ArrayBuffer): void;
  close(code?: number, reason?: string): void;
}

type WebSocketConstructor = new (url: string, protocols?: string[]) => BrowserWebSocket;

export interface BrowserPlatformOptions {
  /** The WebSocket class. Default: the global one. */
  WebSocket?: WebSocketConstructor;
  /** The fetch function. Default: the global one. */
  fetch?: typeof globalThis.fetch;
}

/**
 * Turns the request headers the core sends into subprotocols: `Authorization: Bearer <token>` and `Cz-Role`. Any other
 * header cannot be sent from a browser, and a connection that needs one is refused here rather than sent without it.
 */
export function subprotocolsFor(headers: Record<string, string>): string[] {
  const protocols: string[] = [WebSocketCredentials.protocol];
  for (const [name, value] of Object.entries(headers)) {
    const lower = name.toLowerCase();
    if (lower === 'authorization' && /^Bearer /i.test(value)) {
      protocols.push(WebSocketCredentials.bearerPrefix + value.slice('Bearer '.length).trim());
    } else if (lower === 'cz-role') {
      protocols.push(WebSocketCredentials.rolePrefix + value);
    } else {
      throw new ConnectivitizerError(ErrorCodes.InvalidRequest, `A browser cannot send the header ${name} on a WebSocket.`);
    }
  }
  // Subprotocols are tokens (RFC 6455 4.1); a grant or a token is base64url and dots, a role a word.
  for (const protocol of protocols) {
    if (!/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(protocol)) {
      throw new ConnectivitizerError(ErrorCodes.InvalidRequest, 'A credential contains characters a WebSocket subprotocol cannot carry.');
    }
  }
  return protocols;
}

function webSocketConnector(Constructor: WebSocketConstructor): Platform['connectWebSocket'] {
  return (url, headers) =>
    new Promise((resolve, reject) => {
      let socket: BrowserWebSocket;
      try {
        socket = new Constructor(url, subprotocolsFor(headers));
      } catch (error) {
        reject(error);
        return;
      }
      socket.binaryType = 'arraybuffer';
      let opened = false;
      let closed = false;
      const backlog: (Uint8Array | string)[] = [];
      let closeEvent: { code: number; reason: string } | null = null;
      let messageHandler: WebSocketConnection['onMessage'] = null;
      let closeHandler: WebSocketConnection['onClose'] = null;

      const connection = {
        send: (data: Uint8Array | string) => {
          // A copy of exactly these bytes: the view may be a window into a larger buffer.
          socket.send(typeof data === 'string' ? data : (data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer));
        },
        close: (code?: number, reason?: string) => {
          try {
            socket.close(code, reason);
          } catch {
            // Already closed, or a code the browser does not let a page send.
            try {
              socket.close();
            } catch {
              // Already closed.
            }
          }
        },
      } as WebSocketConnection;
      // Handlers are assigned after the connection is returned; nothing that arrives before may be lost.
      Object.defineProperty(connection, 'onMessage', {
        get: () => messageHandler,
        set: (handler: WebSocketConnection['onMessage']) => {
          messageHandler = handler;
          while (handler && backlog.length > 0) {
            handler(backlog.shift()!);
          }
        },
      });
      Object.defineProperty(connection, 'onClose', {
        get: () => closeHandler,
        set: (handler: WebSocketConnection['onClose']) => {
          closeHandler = handler;
          if (handler && closeEvent) {
            const event = closeEvent;
            closeEvent = null;
            handler(event.code, event.reason);
          }
        },
      });

      socket.onopen = () => {
        if (socket.protocol !== WebSocketCredentials.protocol) {
          // A server that does not take credentials this way would not know who is calling.
          closed = true;
          connection.close(1000, '');
          reject(new Error('The server does not accept credentials as WebSocket subprotocols.'));
          return;
        }
        opened = true;
        resolve(connection);
      };
      socket.onmessage = (event) => {
        const message = typeof event.data === 'string' ? event.data : new Uint8Array(event.data as ArrayBuffer);
        if (messageHandler) {
          messageHandler(message);
        } else {
          backlog.push(message);
        }
      };
      socket.onerror = () => {
        // A browser does not say why: a refused token, an unreachable server and a blocked request look the same.
        if (!opened && !closed) {
          closed = true;
          reject(new Error('The WebSocket connection failed.'));
        }
      };
      socket.onclose = (event) => {
        if (!opened) {
          if (!closed) {
            closed = true;
            reject(new Error(`The WebSocket connection was refused (${event?.code ?? 0} ${event?.reason ?? ''}).`));
          }
          return;
        }
        if (closed) {
          return;
        }
        closed = true;
        const code = event?.code ?? 1006;
        const reason = event?.reason ?? '';
        if (closeHandler) {
          closeHandler(code, reason);
        } else {
          closeEvent = { code, reason };
        }
      };
    });
}

function fetcher(fetchFunction: typeof globalThis.fetch): Platform['fetch'] {
  return async (url, init): Promise<HttpResponse> => {
    const response = await fetchFunction(url, { method: init.method, headers: init.headers, body: init.body, credentials: 'omit' });
    return { status: response.status, text: () => response.text(), header: (name) => response.headers.get(name) };
  };
}

function randomBytes(length: number): Uint8Array {
  const bytes = new Uint8Array(length);
  // getRandomValues fills at most 65536 bytes per call.
  for (let offset = 0; offset < length; offset += 65536) {
    globalThis.crypto.getRandomValues(bytes.subarray(offset, Math.min(offset + 65536, length)));
  }
  return bytes;
}

/** The browser adapter: fetch, WebSocket with credentials as subprotocols, the system's random source, and no UDP. */
export function browserPlatform(options: BrowserPlatformOptions = {}): Platform {
  const WebSocketClass = options.WebSocket ?? (globalThis as unknown as { WebSocket?: WebSocketConstructor }).WebSocket;
  const fetchFunction = options.fetch ?? globalThis.fetch?.bind(globalThis);
  if (!WebSocketClass || !fetchFunction || !globalThis.crypto?.getRandomValues) {
    throw new Error('This runtime lacks WebSocket, fetch or crypto.getRandomValues.');
  }
  return {
    description: 'browser',
    sdk: 'browser',
    randomBytes,
    fetch: fetcher(fetchFunction),
    connectWebSocket: webSocketConnector(WebSocketClass),
  };
}

/**
 * A calling application in a browser or a WebView. Sessions always go through the relay and use the shared key.
 *
 * ```ts
 * import { createClient, serverSentEvents } from '@huelake/connectivitizer/browser';
 * const client = createClient({ auth: { apiKey }, sharedKey });
 * const session = await client.connect('home-pc', ['api']);
 * const response = await session.fetch('api', '/state');
 * ```
 */
export function createClient(options: Omit<ClientOptions, 'platform' | 'certificates' | 'disableDirect'> & { browser?: BrowserPlatformOptions }): ConnectivitizerClient {
  const { browser, ...rest } = options;
  if (rest.sharedKey === undefined || (Array.isArray(rest.sharedKey) && rest.sharedKey.length === 0)) {
    throw new Error('A browser client needs a shared key: it cannot use certificates.');
  }
  return new ConnectivitizerClient({ ...rest, disableDirect: true, platform: browserPlatform(browser) });
}

/**
 * Links this page to an account: the person approves it in the web app (`onPrompt` says where) and the page receives
 * an API key of its own. Keep it where the page keeps its data, and pass it as `auth: { apiKey }` from then on.
 */
export function linkApp(options: LinkOptions & { browser?: BrowserPlatformOptions }): Promise<LinkedApp> {
  const { browser, ...rest } = options;
  return linkWith(browserPlatform(browser), { platformName: 'browser', ...rest });
}

/** A new shared key (`czs_…`) from the browser's random source. Put the same key on the device. */
export function newSharedKey(): string {
  return generateSharedKey(randomBytes);
}
