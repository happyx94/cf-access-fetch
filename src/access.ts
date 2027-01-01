// Copyright 2026 happyx94
// SPDX-License-Identifier: Apache-2.0

import {
  AccessError,
  defaultDetector,
  loginFixable,
  type Challenge,
  type Detector,
  type Reason,
} from './challenge.js';
import { HostMatcher, normalizeHost } from './hosts.js';
import { carriesServiceToken, HEADER_CLIENT_ID, HEADER_CLIENT_SECRET, HEADER_TOKEN, isSensitiveHeader } from './redact.js';
import {
  MemoryStore,
  serviceTokenHeaderValue,
  validateServiceToken,
  type ServiceToken,
  type TokenStore,
} from './store.js';
import { COOKIE_NAME, DEFAULT_EXPIRY_SKEW_MS, jwtLike, Token, tokenFromCookieHeader } from './token.js';

/** A fetch-compatible function. */
export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

/**
 * Runs a sign-in when a request hits a challenge that signing in can fix.
 * Return the new token (a Token or the raw JWT) and it is stored for
 * challenge.host, then the request is retried once. Return nothing if you saved
 * it in the store yourself. Throw to give up.
 *
 * Requests to the same host that hit a challenge while a sign-in is running
 * wait for it and share its result, success or failure. A sign-in is skipped
 * when the store already has a fresh token. The signal aborts only when every
 * request waiting on this sign-in has been aborted.
 */
export type LoginFunction = (
  challenge: Challenge,
  options: { signal: AbortSignal | undefined },
) => Promise<Token | string | null | undefined | void>;

/** Pairs a host pattern with the service token to send it. */
export interface HostServiceToken {
  /** "app.example.com" or "*.example.com". */
  readonly host: string;
  readonly token: ServiceToken;
}

export interface AccessOptions {
  /**
   * Hosts behind Cloudflare Access: "app.example.com" or "*.example.com".
   * Matching ignores case and port. Don't use a wildcard on a domain other
   * people can also host on (*.pages.dev, *.workers.dev, *.github.io): every
   * site there would get your credentials.
   */
  hosts?: readonly string[];
  /**
   * Sent to every protected host that has no entry in serviceTokens. When a
   * service token is sent and Access still answers with a login page, the
   * reason is service_token_rejected and login does not run, so give service
   * tokens and login different hosts.
   */
  serviceToken?: ServiceToken;
  /** Sends a token to the matching host. The first match wins. Each host is also protected. */
  serviceTokens?: readonly HostServiceToken[];
  /**
   * Looks the token up on every request, for tokens that can change at
   * runtime. Return undefined for none. When set, serviceToken and the tokens
   * in serviceTokens are not sent (the hosts in serviceTokens are still
   * protected).
   */
  serviceTokenFor?: (host: string) => ServiceToken | undefined;
  /** Holds sign-in tokens per host. Defaults to a new MemoryStore. */
  store?: TokenStore;
  /**
   * Where the stored token goes: 'header' (cf-access-token, like cloudflared,
   * the default) or 'cookie' (CF_Authorization, like a browser).
   */
  placement?: 'header' | 'cookie';
  /** Runs a sign-in and lets the request retry once. Optional. */
  login?: LoginFunction;
  /** Replaces defaultDetector. */
  detector?: Detector;
  /** The fetch to wrap. Defaults to globalThis.fetch at call time. */
  fetch?: FetchLike;
  /** Also sends credentials over plain http://. Only for tests and trusted local networks. */
  allowInsecureHttp?: boolean;
  /** Stops the wrapper from saving CF_Authorization cookies that Access sets in responses. */
  ignoreSetCookie?: boolean;
  /**
   * Treats tokens as expired this long before exp. Default 30000. Inside that
   * window a stored token is not sent on plain requests, but it stays in the
   * store until two seconds before exp (or expirySkewMs, if smaller). Until
   * then a request that gets the challenge skips the sign-in and retries with
   * the stored token, because a login function may have nothing newer:
   * cloudflared hands out its saved token until it expires.
   */
  expirySkewMs?: number;
  /** Most redirects followed for one request. Default 20, like fetch. */
  maxRedirects?: number;
  /** Replaces Date.now, for tests. */
  now?: () => number;
}

interface Prepared {
  headers: Headers;
  host: string;
  sentService: boolean;
  /** The single header the service token went in, when it used one. */
  serviceHeader?: string;
  sentToken: Token | undefined;
  droppedExpired: boolean;
}

const REDIRECT_CODES = new Set([301, 302, 303, 307, 308]);
const BODY_HEADERS = ['content-type', 'content-length', 'content-encoding', 'content-language', 'content-location'];

/**
 * Adds Cloudflare Access credentials to requests for protected hosts and turns
 * Access challenges into AccessError. Create it with createAccess and call
 * `access.fetch` like fetch.
 */
export class Access {
  readonly #hosts: HostMatcher;
  readonly #serviceTokens: ((host: string) => ServiceToken | undefined) | undefined;
  readonly #store: TokenStore;
  readonly #placement: 'header' | 'cookie';
  readonly #login: LoginFunction | undefined;
  readonly #detect: Detector;
  readonly #fetch: FetchLike | undefined;
  readonly #insecure: boolean;
  readonly #captureCookie: boolean;
  readonly #skew: number;
  /** min(#skew, MAX_RETRY_SKEW_MS) */
  readonly #retrySkew: number;
  readonly #maxRedirects: number;
  readonly #now: () => number;
  readonly #attempts = new Map<string, Attempt>();

  constructor(opts: AccessOptions) {
    const o = opts ?? {};
    const patterns = [...(o.hosts ?? [])];
    const rules: { m: HostMatcher; tok: ServiceToken }[] = [];
    for (const st of o.serviceTokens ?? []) {
      try {
        validateServiceToken(st.token);
      } catch (e) {
        throw new TypeError(`${(e as Error).message} (host ${st.host})`);
      }
      rules.push({ m: new HostMatcher([st.host]), tok: st.token });
      patterns.push(st.host);
    }
    this.#hosts = new HostMatcher(patterns);
    if (this.#hosts.empty) {
      throw new TypeError('cf-access-fetch: no protected hosts: set hosts or serviceTokens');
    }
    if (o.serviceToken !== undefined) validateServiceToken(o.serviceToken);
    const skew = o.expirySkewMs ?? DEFAULT_EXPIRY_SKEW_MS;
    if (!Number.isFinite(skew) || skew < 0) throw new TypeError('cf-access-fetch: expirySkewMs must not be negative');
    const max = o.maxRedirects ?? 20;
    if (!Number.isInteger(max) || max < 0) throw new TypeError('cf-access-fetch: maxRedirects must be a whole number');
    const placement = o.placement ?? 'header';
    if (placement !== 'header' && placement !== 'cookie') {
      throw new TypeError(`cf-access-fetch: unknown placement ${JSON.stringify(placement)}`);
    }
    this.#store = o.store ?? new MemoryStore();
    this.#placement = placement;
    this.#login = o.login;
    this.#detect = o.detector ?? defaultDetector;
    this.#fetch = o.fetch;
    this.#insecure = o.allowInsecureHttp === true;
    this.#captureCookie = o.ignoreSetCookie !== true;
    this.#skew = skew;
    this.#retrySkew = Math.min(skew, MAX_RETRY_SKEW_MS);
    this.#maxRedirects = max;
    this.#now = o.now ?? Date.now;
    if (o.serviceTokenFor) {
      this.#serviceTokens = o.serviceTokenFor;
    } else if (rules.length > 0 || o.serviceToken) {
      const global = o.serviceToken;
      this.#serviceTokens = (host) => rules.find((r) => r.m.match(host))?.tok ?? global;
    }
    this.fetch = this.fetch.bind(this);
  }

  /** The token store in use. */
  get store(): TokenStore {
    return this.#store;
  }

  /**
   * Reports whether requests to u get credentials: a protected host, over
   * HTTPS (or wss) unless allowInsecureHttp is set.
   */
  applies(u: string | URL): boolean {
    let url: URL;
    try {
      url = new URL(String(u));
    } catch {
      return false;
    }
    const s = url.protocol;
    if (s !== 'https:' && s !== 'wss:' && !(this.#insecure && (s === 'http:' || s === 'ws:'))) return false;
    return this.#hosts.match(url.hostname);
  }

  /** Forgets the stored token for host. */
  async signOut(host: string): Promise<void> {
    await this.#store.delete(normalizeHost(host));
  }

  /**
   * Returns a fetch that goes through this Access but calls base underneath,
   * for libraries that accept a custom fetch.
   */
  wrap(base: FetchLike): FetchLike {
    return (input, init) => this.#run(input, init, base);
  }

  /**
   * Works like fetch. Requests to protected hosts get credentials, redirects
   * are followed here so credentials never reach another host, and an Access
   * challenge rejects with AccessError instead of resolving to a login page.
   */
  fetch(input: string | URL | Request, init?: RequestInit): Promise<Response> {
    return this.#run(input, init, undefined);
  }

  /**
   * The headers a request to u would get, for clients this package can't
   * wrap: a WebSocket, an EventSource polyfill, a media player. Empty when u
   * isn't covered by applies. A stored token inside expirySkewMs is left out,
   * and one within two seconds of exp is also dropped.
   *
   * Once handed out, these headers are yours to protect. A client that copies
   * headers onto redirects can send them to another host.
   */
  async headers(u: string | URL, options: { includeServiceToken?: boolean } = {}): Promise<Headers> {
    const out = new Headers();
    if (!this.applies(u)) return out;
    const p = await this.#prepare(new URL(String(u)), new Headers(), false, options.includeServiceToken !== false, undefined);
    const keys = [HEADER_CLIENT_ID, HEADER_CLIENT_SECRET, HEADER_TOKEN, 'cookie'];
    if (p.serviceHeader) keys.push(p.serviceHeader);
    for (const k of keys) {
      const v = p.headers.get(k);
      if (v !== null) out.set(k, v);
    }
    return out;
  }

  toString(): string {
    return `Access{hosts: ${this.#hosts}, serviceTokens: ${this.#serviceTokens ? 'configured' : 'none'}, login: ${
      this.#login !== undefined
    }}`;
  }

  async #run(
    input: string | URL | Request,
    init: RequestInit | undefined,
    base: FetchLike | undefined,
  ): Promise<Response> {
    const doFetch: FetchLike = base ?? this.#fetch ?? ((i, o) => globalThis.fetch(i, o));
    const req = new Request(input, init);
    // Plain bodies (string, bytes, Blob, FormData, URLSearchParams) are read
    // once and sent as bytes on every hop and retry. Anything else, including
    // the body of a Request passed in, is a one-shot stream: it is neither
    // retried after a sign-in nor resent on a 307/308.
    const hasBody = req.body !== null;
    const replayable = !hasBody || (init?.body != null && isPlainBody(init.body));
    const bytes = hasBody && replayable ? new Uint8Array(await req.arrayBuffer()) : null;
    const extra = extraOptions(input, init);
    let state: Hop = {
      url: new URL(req.url),
      method: req.method,
      headers: new Headers(req.headers),
      withBody: hasBody,
      downgraded: false,
    };
    let sent = false;
    const take = (): BodyInit | null => {
      if (!state.withBody) return null;
      if (bytes) return bytes;
      if (sent) throw new TypeError('cf-access-fetch: the request body is a stream and cannot be sent again');
      sent = true;
      return req.body;
    };
    const mode = req.redirect;
    let first = true;
    let loggedIn = false;
    // The token the sign-in returned, sent on the retry and on later hops to
    // the same host instead of reading the store again.
    let signedIn: SignedIn | undefined;
    for (let hops = 0; ; hops++) {
      const result = await this.#send(state, take(), extra, doFetch, req.signal, first ? false : loggedIn, signedIn);
      first = false;
      if (result.error) {
        const err = result.error;
        if (loggedIn || !this.#login || !loginFixable(err.challenge)) throw err;
        if (state.withBody && !replayable) throw err;
        try {
          signedIn = { host: err.challenge.host, token: await this.#runLogin(err.challenge, req.signal) };
        } catch (loginErr) {
          if (req.signal?.aborted) throw loginErr;
          throw new AccessError(err.challenge, loginErr);
        }
        loggedIn = true;
        const again = await this.#send(state, take(), extra, doFetch, req.signal, true, signedIn);
        if (again.error) throw again.error;
        result.response = again.response;
      }
      const res = result.response!;
      if (!REDIRECT_CODES.has(res.status) || mode === 'manual') return hops > 0 ? markRedirected(res) : res;
      const loc = res.headers.get('location');
      if (loc === null) return hops > 0 ? markRedirected(res) : res;
      if (mode === 'error') {
        await discard(res);
        throw new TypeError('cf-access-fetch: redirect not allowed (redirect: "error")');
      }
      if (hops >= this.#maxRedirects) {
        await discard(res);
        throw new TypeError('cf-access-fetch: too many redirects');
      }
      let next: URL;
      try {
        next = new URL(loc, state.url);
      } catch {
        await discard(res);
        throw new TypeError('cf-access-fetch: redirect has an invalid Location');
      }
      if (next.protocol !== 'https:' && next.protocol !== 'http:') {
        await discard(res);
        throw new TypeError('cf-access-fetch: redirect to an unsupported scheme');
      }
      if (next.username !== '' || next.password !== '') {
        await discard(res);
        throw new TypeError('cf-access-fetch: redirect Location has a user name or password');
      }
      await discard(res);
      state = nextHop(state, res.status, next);
    }
  }

  async #send(
    hop: Hop,
    body: BodyInit | null,
    extra: Record<string, unknown>,
    doFetch: FetchLike,
    signal: AbortSignal | undefined,
    force: boolean,
    signedIn: SignedIn | undefined,
  ): Promise<{ response?: Response; error?: AccessError }> {
    // After an https hop redirected to http, nothing is added even with
    // allowInsecureHttp: the caller asked for https.
    const protectedHop = !hop.downgraded && this.applies(hop.url) && !hostOverridden(hop.headers, hop.url);
    let p: Prepared | undefined;
    let headers = hop.headers;
    if (protectedHop) {
      p = await this.#prepare(hop.url, hop.headers, force, true, signedIn);
      headers = p.headers;
    }
    const init: RequestInit & { duplex?: 'half' } = {
      ...extra,
      method: hop.method,
      headers,
      redirect: 'manual',
      signal,
    };
    if (body !== null) {
      init.body = body;
      if (isStream(body)) init.duplex = 'half';
    }
    const res = await doFetch(hop.url.toString(), init);
    if (!p) return { response: res };
    const err = await this.#examine(p, hop.url, res);
    if (err) {
      await discard(res);
      return { error: err };
    }
    return { response: res };
  }

  // signedIn is set after a sign-in: its token is sent to that host instead of
  // the stored one (another request may have removed that meanwhile), even
  // inside expirySkewMs.
  async #prepare(
    url: URL,
    base: Headers,
    force: boolean,
    includeService: boolean,
    signedIn: SignedIn | undefined,
  ): Promise<Prepared> {
    const headers = new Headers(base);
    const p: Prepared = {
      headers,
      host: normalizeHost(url.hostname),
      sentService: false,
      sentToken: undefined,
      droppedExpired: false,
    };
    if (headers.has(HEADER_CLIENT_ID) && headers.has(HEADER_CLIENT_SECRET)) {
      // The caller sent their own service token.
      p.sentService = true;
    } else if (
      includeService &&
      this.#serviceTokens &&
      !headers.has(HEADER_CLIENT_ID) &&
      !headers.has(HEADER_CLIENT_SECRET)
    ) {
      const tok = this.#serviceTokens(p.host);
      if (tok) {
        validateServiceToken(tok);
        if (tok.headerName === undefined) {
          headers.set(HEADER_CLIENT_ID, tok.clientId);
          headers.set(HEADER_CLIENT_SECRET, tok.clientSecret);
          p.sentService = true;
        } else if (!headers.has(tok.headerName)) {
          headers.set(tok.headerName, serviceTokenHeaderValue(tok));
          p.sentService = true;
          p.serviceHeader = tok.headerName;
        } else if (carriesServiceToken(headers.get(tok.headerName)!)) {
          // The caller sent their own single-header service token.
          p.sentService = true;
        }
      }
    }
    const retryTok = signedIn && signedIn.host === p.host ? signedIn.token : undefined;
    const t = retryTok ?? (await this.#store.get(p.host));
    if (t) {
      if (t.expired(this.#now(), this.#retrySkew)) {
        await this.#deleteIfSame(p.host, t);
        p.droppedExpired = true;
      } else if (!retryTok && t.expired(this.#now(), this.#skew)) {
        // Inside expirySkewMs: not sent, but kept for the sign-in and the
        // retry (see AccessOptions.expirySkewMs).
        p.droppedExpired = true;
      } else if (this.#attachToken(headers, t, force)) {
        p.sentToken = t;
      }
    }
    return p;
  }

  #attachToken(h: Headers, t: Token, force: boolean): boolean {
    if (this.#placement === 'cookie') {
      let existing = h.get('cookie') ?? '';
      if (tokenFromCookieHeader(existing)) {
        if (!force) return false;
        existing = withoutCookie(existing, COOKIE_NAME);
      }
      const c = `${COOKIE_NAME}=${t.jwt}`;
      h.set('cookie', existing.trim() ? `${existing}; ${c}` : c);
      return true;
    }
    if (h.has(HEADER_TOKEN) && !force) return false;
    h.set(HEADER_TOKEN, t.jwt);
    return true;
  }

  async #deleteIfSame(host: string, t: Token): Promise<void> {
    const cur = await this.#store.get(host);
    if (cur && cur.jwt === t.jwt) await this.#store.delete(host);
  }

  async #examine(p: Prepared, url: URL, res: Response): Promise<AccessError | undefined> {
    if (this.#captureCookie) await this.#saveCookies(p.host, res);
    let ch: Awaited<ReturnType<Detector>>;
    try {
      ch = await this.#detect(res, url);
    } catch (e) {
      await discard(res);
      throw e;
    }
    if (!ch) return undefined;
    let reason: Reason;
    if (p.sentService) reason = 'service_token_rejected';
    else if (ch.reason === 'denied') reason = 'denied';
    else if (p.droppedExpired) reason = 'token_expired';
    else reason = 'login_required';
    if (p.sentToken && reason === 'login_required') {
      // The edge no longer takes this token (revoked, or expired by its clock), so forget it.
      await this.#deleteIfSame(p.host, p.sentToken);
    }
    // The store, the sign-in lock and the login function all key on this
    // host, so a custom detector can't move them.
    return new AccessError({ ...ch, reason, host: p.host, url });
  }

  async #saveCookies(host: string, res: Response): Promise<void> {
    for (const raw of setCookies(res.headers)) {
      const parts = raw.split(';');
      const first = parts[0] ?? '';
      const i = first.indexOf('=');
      if (i < 0 || first.slice(0, i).trim() !== COOKIE_NAME) continue;
      const value = first.slice(i + 1).trim().replace(/^"|"$/g, '');
      let gone = value === '';
      for (const attr of parts.slice(1)) {
        const [k = '', v = ''] = attr.split('=', 2).map((s) => s.trim());
        const key = k.toLowerCase();
        if (key === 'max-age' && /^-?\d+$/.test(v) && Number(v) <= 0) gone = true;
        if (key === 'expires') {
          const at = Date.parse(attr.slice(attr.indexOf('=') + 1).trim());
          if (!Number.isNaN(at) && at < this.#now()) gone = true;
        }
      }
      if (gone) {
        await this.#store.delete(host);
        continue;
      }
      const t = jwtLike(value);
      if (t && !t.expired(this.#now(), this.#skew)) await this.#store.set(host, t);
    }
  }

  // Returns the token for the retry: the one found or stored, or the store's
  // token if the login function saved its own.
  async #runLogin(c: Challenge, signal: AbortSignal | undefined): Promise<Token | undefined> {
    let a = this.#attempts.get(c.host);
    if (!a || a.ctl.signal.aborted) {
      const ctl = new AbortController();
      const attempt: Attempt = { ctl, live: 0, done: Promise.resolve(undefined) };
      attempt.done = this.#signIn(c, ctl.signal).finally(() => {
        if (this.#attempts.get(c.host) === attempt) this.#attempts.delete(c.host);
      });
      attempt.done.catch(() => {});
      this.#attempts.set(c.host, attempt);
      a = attempt;
    }
    return join(a, signal);
  }

  async #signIn(c: Challenge, signal: AbortSignal): Promise<Token | undefined> {
    // #retrySkew, not #skew: a token inside expirySkewMs is still the one a
    // sign-in would hand back (see AccessOptions.expirySkewMs).
    const cur = await this.#store.get(c.host);
    if (cur && !cur.expired(this.#now(), this.#retrySkew)) return cur;
    const got = await this.#login!(c, { signal });
    if (got !== undefined && got !== null) {
      const t = typeof got === 'string' ? new Token(got) : got;
      if (!(t instanceof Token)) throw new TypeError('cf-access-fetch: login must return a Token, a JWT string or nothing');
      await this.#store.set(c.host, t);
      return t;
    }
    return (await this.#store.get(c.host)) ?? undefined;
  }
}

interface Attempt {
  ctl: AbortController;
  /** Waiters that have not been aborted. */
  live: number;
  done: Promise<Token | undefined>;
}

interface SignedIn {
  host: string;
  token: Token | undefined;
}

// Caps the skew that decides when a stored token leaves the store, when a
// sign-in stops reusing it, and whether the retry sends it.
const MAX_RETRY_SKEW_MS = 2000;

// Waits for a shared sign-in. The sign-in's own signal aborts once every
// waiter has been aborted.
function join(a: Attempt, signal: AbortSignal | undefined): Promise<Token | undefined> {
  a.live++;
  if (!signal) return a.done;
  const leave = () => {
    a.live--;
    if (a.live === 0) a.ctl.abort(signal.reason);
  };
  if (signal.aborted) {
    leave();
    return Promise.reject(signal.reason);
  }
  return new Promise<Token | undefined>((resolve, reject) => {
    const onAbort = () => {
      leave();
      reject(signal.reason);
    };
    signal.addEventListener('abort', onAbort, { once: true });
    a.done.then(
      (t) => {
        signal.removeEventListener('abort', onAbort);
        resolve(t);
      },
      (e) => {
        signal.removeEventListener('abort', onAbort);
        reject(e);
      },
    );
  });
}

/** Creates an Access. See AccessOptions. */
export function createAccess(options: AccessOptions): Access {
  return new Access(options);
}

interface Hop {
  url: URL;
  method: string;
  headers: Headers;
  withBody: boolean;
  /** An earlier hop went from https to http. */
  downgraded: boolean;
}

function nextHop(h: Hop, status: number, next: URL): Hop {
  let method = h.method;
  let withBody = h.withBody;
  const headers = new Headers(h.headers);
  if ((status === 303 && method !== 'GET' && method !== 'HEAD') || ((status === 301 || status === 302) && method === 'POST')) {
    method = 'GET';
    withBody = false;
    for (const k of BODY_HEADERS) headers.delete(k);
  }
  if (next.origin !== h.url.origin) {
    // Like fetch drops Authorization on a cross-origin redirect, but for every
    // credential header, including ones the caller set by hand. A Host
    // override is dropped too, as undici does.
    const drop: string[] = [];
    headers.forEach((v, k) => {
      if (isSensitiveHeader(k) || k.startsWith('cf-access-') || k === 'host' || carriesServiceToken(v)) drop.push(k);
    });
    for (const k of drop) headers.delete(k);
  }
  const downgraded = h.downgraded || (h.url.protocol === 'https:' && next.protocol === 'http:');
  return { url: next, method, headers, withBody, downgraded };
}

// fetch sets redirected on a response it reached through a redirect. The
// inner fetch only ever saw the last hop, so set it here to match.
function markRedirected(res: Response): Response {
  if (!res.redirected) {
    try {
      Object.defineProperty(res, 'redirected', { value: true, configurable: true });
      const clone = res.clone;
      Object.defineProperty(res, 'clone', { value: () => markRedirected(clone.call(res)), configurable: true });
    } catch {
      // A runtime that won't let us mark it still returns the right response.
    }
  }
  return res;
}

function hostOverridden(h: Headers, url: URL): boolean {
  const host = h.get('host');
  if (!host) return false;
  let name = host.trim();
  const m = /^\[([^\]]+)\](?::\d+)?$/.exec(name);
  if (m) name = m[1]!;
  else if (/^[^:]+:\d+$/.test(name)) name = name.slice(0, name.lastIndexOf(':'));
  return normalizeHost(name) !== normalizeHost(url.hostname);
}

function withoutCookie(header: string, name: string): string {
  return header
    .split(';')
    .map((p) => p.trim())
    .filter((p) => p !== '' && p.split('=', 1)[0]!.trim() !== name)
    .join('; ');
}

function setCookies(h: Headers): string[] {
  const g = (h as Headers & { getSetCookie?: () => string[] }).getSetCookie;
  if (typeof g === 'function') return g.call(h);
  const joined = h.get('set-cookie');
  if (!joined) return [];
  // Older runtimes join Set-Cookie with ", ". Split only where a new name=value starts.
  return joined.split(/,(?=\s*[^;,=\s]+=)/).map((s) => s.trim());
}

function isStream(b: unknown): boolean {
  return typeof ReadableStream !== 'undefined' && b instanceof ReadableStream;
}

function isPlainBody(b: unknown): boolean {
  return (
    typeof b === 'string' ||
    b instanceof ArrayBuffer ||
    ArrayBuffer.isView(b) ||
    (typeof Blob !== 'undefined' && b instanceof Blob) ||
    (typeof FormData !== 'undefined' && b instanceof FormData) ||
    (typeof URLSearchParams !== 'undefined' && b instanceof URLSearchParams)
  );
}

// Fetch options to pass through to the inner fetch. Standard options are
// carried only when they differ from the default, because some runtimes
// (Workers) throw on options they don't implement. Runtime-specific options
// the caller passed (undici dispatcher, Bun proxy or tls, Deno client, the
// Workers cf object) are passed as given.
const STANDARD_DEFAULTS: Record<string, unknown> = {
  cache: 'default',
  credentials: 'same-origin',
  integrity: '',
  keepalive: false,
  referrer: 'about:client',
  referrerPolicy: '',
};
const HANDLED = new Set(['body', 'headers', 'method', 'redirect', 'signal', 'window', 'duplex', 'mode', 'priority']);

function extraOptions(input: string | URL | Request, init: RequestInit | undefined): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (typeof Request !== 'undefined' && input instanceof Request) {
    const r = input as unknown as Record<string, unknown>;
    for (const k of Object.keys(STANDARD_DEFAULTS)) {
      const v = r[k];
      if (v !== undefined && v !== STANDARD_DEFAULTS[k]) out[k] = v;
    }
    if (r.cf !== undefined && r.cf !== null) out.cf = r.cf;
  }
  if (init) {
    for (const [k, v] of Object.entries(init)) {
      if (HANDLED.has(k) || v === undefined) continue;
      if (k in STANDARD_DEFAULTS && v === STANDARD_DEFAULTS[k]) {
        delete out[k];
        continue;
      }
      out[k] = v;
    }
  }
  return out;
}

async function discard(res: Response): Promise<void> {
  try {
    await res.body?.cancel();
  } catch {
    // ignore
  }
}
