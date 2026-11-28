import { ConnectivitizerError, ErrorCodes } from './errors.js';
import { type GrantKeys, type GrantValidation, parseJwks, readKeyId, validateGrant } from './grants.js';
import type { Platform } from './platform.js';
import { parseRetryAfter } from './reconnect.js';

// The machine-facing REST calls of the control plane (protocol section 11).

export interface TokenResponse {
  accessToken: string;
  expiresIn: number;
  endpointType: string;
  endpointId: string;
  workspaceId: string;
  /** The control plane's clock, Unix seconds. */
  serverTime?: number;
  /** Device logins: the name the device is addressed by. */
  slug?: string;
}

/** A certificate and the proof that its key belongs to the caller (protocol section 11.3). */
export interface IdentityRegistration {
  identityCertificatePem: string;
  timestamp: number;
  identitySignature: string;
}

export interface EnrollRequest {
  token: string;
  name: string;
  platform?: string;
  agentVersion?: string;
  authPublicKeyPem: string;
  identityCertificatePem: string;
  timestamp: number;
  /** Both signatures are over the same proof string, base64 of the 64-byte r||s form. */
  authSignature: string;
  identitySignature: string;
}

export interface EnrollResponse {
  deviceId: string;
  workspaceId: string;
  name: string;
  slug: string;
}

export interface LinkStartResponse {
  userCode: string;
  deviceCode: string;
  verificationUrl: string;
  verificationUrlComplete: string;
  expiresIn: number;
  interval: number;
}

export interface LinkTokenResponse {
  status: 'pending' | 'approved' | string;
  apiKey?: string;
  workspaceId?: string;
  workspaceName?: string;
  credentialId?: string;
  client?: string;
  /** Whether the key may manage the workspace. */
  manage?: boolean;
  /** When the key stops working, if it does (ISO 8601). */
  expiresAt?: string | null;
}

/** A device an application may open sessions to. */
export interface ReachableDevice {
  id: string;
  /** What the device calls itself. */
  name: string;
  /** The name sessions are opened to. */
  slug: string;
  /** A name people gave the device in the web app. */
  alias?: string | null;
  online: boolean;
  /** What the device's software announced; empty while it is offline. `path.udp-kcp` means it offers peer-to-peer. */
  capabilities: string[];
  /** The services of the device this application may use. */
  services: string[];
  /** The device's library, as it last said, is too old for the platform: it is refused until its software is updated. */
  libraryUnsupported?: boolean;
}

/** The API a client or device talks to when it names none. */
export const DEFAULT_API_URL = 'https://api.connectivitizer.com/api/connectivitizer';

export class PlatformApi {
  readonly baseUrl: string;

  constructor(
    apiUrl: string | undefined,
    private readonly platform: Platform,
  ) {
    this.baseUrl = (apiUrl || DEFAULT_API_URL).replace(/\/+$/, '') + '/';
  }

  /** The signaling endpoint that belongs to this API. */
  get signalUrl(): string {
    return this.baseUrl.replace(/^http/, 'ws') + 'v1/signal';
  }

  /** Exchanges an application's API key for an access token, registering its certificate if it has one. */
  credentialToken(apiKey: string, identity?: IdentityRegistration): Promise<TokenResponse> {
    return this.token('v1/auth/credential/token', { apiKey, ...identity });
  }

  /** Logs a device in with a device key and its name. The first login under a name creates the device. */
  deviceKeyToken(key: string, name: string, platformName?: string, agentVersion?: string, identity?: IdentityRegistration): Promise<TokenResponse> {
    return this.token('v1/auth/device-key/token', { key, name, platform: platformName, agentVersion, ...identity });
  }

  /**
   * For an application whose user is signed in: exchanges the user's access token for a token to
   * connect with, as the client `client` of the workspace.
   */
  appToken(userAccessToken: string, workspaceId: string, client: string): Promise<TokenResponse> {
    return this.token('v1/auth/app/token', { workspaceId, client }, userAccessToken);
  }

  /**
   * Enrolls a device with a one-time token (protocol section 11.2). The caller made both keys
   * itself; only their public halves and proofs of possession are sent.
   */
  enroll(request: EnrollRequest): Promise<EnrollResponse> {
    return this.post<EnrollResponse>('v1/devices/enroll', request);
  }

  /** The challenge an enrolled device signs with its login key. */
  deviceChallenge(deviceId: string): Promise<{ challenge: string; expiresIn: number }> {
    return this.post('v1/auth/device/challenge', { deviceId });
  }

  /** Logs an enrolled device in with the signature over its challenge. */
  deviceToken(deviceId: string, challenge: string, signature: string): Promise<TokenResponse> {
    return this.token('v1/auth/device/token', { deviceId, challenge, signature });
  }

  /** An app asks to be linked to somebody's account. Nothing is granted until that person approves in the web app. */
  startLink(client: string, platformName?: string, manage?: boolean): Promise<LinkStartResponse> {
    return this.post<LinkStartResponse>('v1/auth/link', { client, platform: platformName, manage: manage ? true : undefined });
  }

  /** Whether a link was approved: "pending", or "approved" with the API key - once. Refused and expired links reject. */
  pollLink(deviceCode: string): Promise<LinkTokenResponse> {
    return this.post<LinkTokenResponse>('v1/auth/link/token', { deviceCode });
  }

  /** The devices the application behind `accessToken` may open sessions to. */
  reachableDevices(accessToken: string): Promise<ReachableDevice[]> {
    return this.request('GET', 'v1/devices', undefined, accessToken) as Promise<ReachableDevice[]>;
  }

  /** The public keys session grants are signed with. */
  async grantKeys(): Promise<GrantKeys> {
    return parseJwks(await this.request('GET', '.well-known/jwks.json'));
  }

  /** A login: its answer must carry a token, or it is a passing failure like any other unusable answer. */
  private async token(path: string, body: unknown, bearer?: string): Promise<TokenResponse> {
    const answer = (await this.request('POST', path, body, bearer)) as Partial<TokenResponse> | null;
    if (typeof answer?.accessToken !== 'string' || answer.accessToken.length === 0) {
      throw new ConnectivitizerError(ErrorCodes.SignalingUnavailable, 'The API answered the login without an access token.');
    }
    return answer as TokenResponse;
  }

  private post<T>(path: string, body: unknown, bearer?: string): Promise<T> {
    return this.request('POST', path, body, bearer) as Promise<T>;
  }

  private async request(method: string, path: string, body?: unknown, bearer?: string): Promise<unknown> {
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }
    if (bearer) {
      headers.Authorization = `Bearer ${bearer}`;
    }

    let status: number;
    let text: string;
    let retryAfter: number | undefined;
    try {
      const response = await this.platform.fetch(this.baseUrl + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
      status = response.status;
      text = await response.text();
      retryAfter = status === 503 || status === 429 ? parseRetryAfter(response.header?.('retry-after')) : undefined;
    } catch (error) {
      throw new ConnectivitizerError(ErrorCodes.SignalingUnavailable, `The Connectivitizer API at ${this.baseUrl} could not be reached.`, { cause: error });
    }

    let parsed: unknown = null;
    try {
      parsed = text.length > 0 ? JSON.parse(text) : null;
    } catch {
      parsed = null;
    }
    // Only the API names its refusals. An answer without a code comes from something in between (a proxy while
    // the API restarts, a captive portal) and is a passing failure: devices keep retrying instead of giving up.
    if (status >= 200 && status < 300) {
      if (parsed === null) {
        throw new ConnectivitizerError(ErrorCodes.SignalingUnavailable, 'The API returned an empty response.');
      }
      return parsed;
    }
    const failure = parsed as { error?: unknown; message?: unknown } | null;
    const code = typeof failure?.error === 'string' ? failure.error
      : status === 401 ? ErrorCodes.Unauthenticated
      : status === 429 ? ErrorCodes.RateLimited
      : ErrorCodes.SignalingUnavailable;
    throw new ConnectivitizerError(code, typeof failure?.message === 'string' ? failure.message : `The API refused the request (${status} ${code}).`, { retryAfter });
  }
}

/**
 * Verifies grants offline with the control plane's published keys (protocol section 11.6). It fetches them when a key id
 * it does not know appears, at most once in 30 s, and forgets the keys grants are no longer signed with: those the latest
 * document does not list, and those the latest `welcome` does not name.
 */
export class GrantVerifier {
  private static readonly minRefreshMs = 30_000;
  private keys: GrantKeys = new Map();
  /** Every key id this verifier has seen in a document. */
  private readonly seen = new Set<string>();
  /**
   * Key ids a `welcome` left out of its `grantKeys`: not used again, even while a document still lists them, until a
   * later `welcome` names them. A key published only after that `welcome` is not among them.
   */
  private readonly withdrawn = new Set<string>();
  /** The `grantKeys` of a `welcome` whose fetch is under way: what that document lists beyond them is withdrawn too. */
  private welcomeListed: Set<string> | null = null;
  private lastRefresh = Number.NEGATIVE_INFINITY;
  /** A `429` on the keys document: not asked for again before then (clock milliseconds). */
  private notBefore = 0;
  private refreshing: Promise<void> | null = null;

  /** @param clock milliseconds, for the 30 s between two fetches (tests replace it). */
  constructor(
    private readonly api: PlatformApi,
    private readonly nowSeconds: () => number,
    private readonly clock: () => number = Date.now,
  ) {}

  /** The key ids grants are verified with at this moment. */
  get keyIds(): string[] {
    return [...this.keys.keys()];
  }

  async validate(token: string, forSessionStart: boolean): Promise<GrantValidation> {
    const keyId = readKeyId(token);
    if (keyId === null) {
      return { error: ErrorCodes.GrantInvalid };
    }
    if (!this.keys.has(keyId)) {
      await this.refresh();
    }
    return this.validateKnown(token, forSessionStart);
  }

  /** Validates with the keys already known, without waiting on the network. */
  validateKnown(token: string, forSessionStart: boolean): GrantValidation {
    return validateGrant(token, this.keys, this.nowSeconds(), forSessionStart);
  }

  /**
   * `grantKeys` of a `welcome`: the keys grants may be signed with now. Every other key known so far is forgotten, so a
   * grant or renewal signed with it is refused; a key id not known yet makes the verifier fetch the keys (in the
   * background, at most once in 30 s). A control plane that does not send the list changes nothing.
   */
  applyWelcome(grantKeys: unknown): void {
    if (!Array.isArray(grantKeys)) {
      return;
    }
    const listed = new Set(grantKeys.filter((kid): kid is string => typeof kid === 'string'));
    for (const kid of [...this.seen, ...this.keys.keys()]) {
      if (!listed.has(kid)) {
        this.withdrawn.add(kid);
        this.keys.delete(kid);
      }
    }
    for (const kid of listed) {
      this.withdrawn.delete(kid);
    }
    if ([...listed].some((kid) => !this.keys.has(kid))) {
      this.welcomeListed = listed;
      void this.refresh();
    }
  }

  private refresh(): Promise<void> {
    if (this.refreshing) {
      return this.refreshing;
    }
    const now = this.clock();
    if (now - this.lastRefresh < GrantVerifier.minRefreshMs || now < this.notBefore) {
      this.welcomeListed = null;
      return Promise.resolve();
    }
    this.lastRefresh = now;
    this.refreshing = this.api
      .grantKeys()
      .then((keys) => this.adopt(keys))
      // Without keys the grant simply does not validate; the caller reports GRANT_INVALID.
      .catch((error: unknown) => {
        const retryAfter = error instanceof ConnectivitizerError ? error.retryAfter : undefined;
        if (retryAfter !== undefined) {
          this.notBefore = this.clock() + retryAfter * 1000;
        }
      })
      .finally(() => {
        this.refreshing = null;
        this.welcomeListed = null;
      });
    return this.refreshing;
  }

  /**
   * A fetched document is the list of keys: what it no longer lists is forgotten. A document without a single usable key
   * is a broken answer, not the end of every key, and changes nothing.
   */
  private adopt(document: GrantKeys): void {
    if (document.size === 0) {
      return;
    }
    const keys: GrantKeys = new Map();
    for (const [kid, key] of document) {
      if (this.welcomeListed !== null && !this.welcomeListed.has(kid)) {
        // Fetched because of a welcome: the document of that moment, of which the welcome named only some keys.
        this.withdrawn.add(kid);
      }
      this.seen.add(kid);
      if (!this.withdrawn.has(kid)) {
        keys.set(kid, key);
      }
    }
    this.keys = keys;
  }
}
