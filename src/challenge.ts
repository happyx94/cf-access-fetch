// Copyright 2026 happyx94
// SPDX-License-Identifier: Apache-2.0

import { normalizeHost } from './hosts.js';
import { redactUrl } from './redact.js';

/** Why Cloudflare Access stopped a request. */
export type Reason =
  /** No usable credential. Access redirected to its login page or answered 401. */
  | 'login_required'
  /** The stored token had expired and was dropped. Sign in again. */
  | 'token_expired'
  /** A service token was sent and Access still refused it (wrong, revoked, expired, or not in a Service Auth policy). */
  | 'service_token_rejected'
  /** Access answered 403: the identity isn't allowed by the policy. A stored token is kept. */
  | 'denied';

/** A Cloudflare Access answer to a request on a protected host. */
export interface Challenge {
  /** The protected host, in lower case. */
  readonly host: string;
  /**
   * The request URL that was stopped. Opening it in a browser starts the
   * sign-in and lands back on the app.
   */
  readonly url: URL;
  /**
   * Where Access redirected to (https://<team>.cloudflareaccess.com/... or
   * https://<host>/cdn-cgi/access/login/...). Undefined for a 401 or 403.
   */
  readonly loginUrl: URL | undefined;
  readonly reason: Reason;
  /** The HTTP status Access answered with. */
  readonly status: number;
  /** The CF-Ray header, useful when asking Cloudflare support. */
  readonly ray: string | undefined;
}

/** Reports whether signing in can fix this challenge. */
export function loginFixable(c: Pick<Challenge, 'reason'>): boolean {
  return c.reason === 'login_required' || c.reason === 'token_expired';
}

/** Describes a challenge with query values masked. */
export function describeChallenge(c: Challenge): string {
  return `Challenge{host: ${c.host}, reason: ${c.reason}, status: ${c.status}, url: ${redactUrl(c.url)}, loginUrl: ${
    c.loginUrl ? redactUrl(c.loginUrl) : 'none'
  }, ray: ${c.ray ?? ''}}`;
}

/**
 * Thrown by the wrapped fetch when Cloudflare Access stops a request. Check
 * `loginRequired` (a sign-in can fix it) or `challenge.reason`.
 * Messages never contain credentials.
 */
export class AccessError extends Error {
  override readonly name = 'AccessError';
  /** 'CF_ACCESS_LOGIN_REQUIRED' when a sign-in can fix it, else 'CF_ACCESS_DENIED'. */
  readonly code: 'CF_ACCESS_LOGIN_REQUIRED' | 'CF_ACCESS_DENIED';
  readonly challenge: Challenge;
  /** What your login function threw, when one ran and failed. Also set as `cause`. */
  readonly loginError: unknown;

  constructor(challenge: Challenge, loginError?: unknown) {
    const fixable = loginFixable(challenge);
    let msg = fixable
      ? `cf-access-fetch: Cloudflare Access sign-in required for ${challenge.host} (${challenge.reason.replace(/_/g, ' ')})`
      : `cf-access-fetch: Cloudflare Access denied the request to ${challenge.host} (${challenge.reason.replace(/_/g, ' ')}, HTTP ${challenge.status})`;
    if (loginError !== undefined) {
      msg += ': sign-in failed: ' + (loginError instanceof Error ? loginError.message : String(loginError));
    }
    super(msg, loginError !== undefined ? { cause: loginError } : undefined);
    this.code = fixable ? 'CF_ACCESS_LOGIN_REQUIRED' : 'CF_ACCESS_DENIED';
    this.challenge = challenge;
    this.loginError = loginError;
  }

  /** True when a sign-in can fix this (login_required, token_expired). */
  get loginRequired(): boolean {
    return loginFixable(this.challenge);
  }

  /** A JSON form with URLs masked. */
  toJSON(): { name: string; code: string; message: string; challenge: string } {
    return { name: this.name, code: this.code, message: this.message, challenge: describeChallenge(this.challenge) };
  }
}

// console.log and util.inspect show the masked form, not the challenge URLs.
Object.defineProperty(AccessError.prototype, Symbol.for('nodejs.util.inspect.custom'), {
  value(this: AccessError) {
    const cause = this.loginError !== undefined ? `\n  cause: ${String(this.loginError)}` : '';
    return `${this.stack ?? `${this.name}: ${this.message}`}\n  code: ${this.code}\n  challenge: ${describeChallenge(this.challenge)}${cause}`;
  },
});

/** Reports whether err is an AccessError, also across copies of this package. */
export function isAccessError(err: unknown): err is AccessError {
  return (
    err instanceof AccessError ||
    (err instanceof Error && err.name === 'AccessError' && typeof (err as { challenge?: unknown }).challenge === 'object')
  );
}

/**
 * Decides whether a response is a Cloudflare Access challenge. Returns
 * undefined for a normal response. The wrapper refines the reason based on
 * what it sent. A detector must not consume `response.body`; use
 * `response.clone()` to read it.
 */
export type Detector = (
  response: Response,
  url: URL,
) => Omit<Challenge, 'host' | 'url'> | undefined | Promise<Omit<Challenge, 'host' | 'url'> | undefined>;

/**
 * The detector used unless one is configured:
 *
 * - A 3xx whose Location points at *.cloudflareaccess.com (or .org) or at a
 *   /cdn-cgi/access/login path is a login redirect. This is the check
 *   cloudflared itself makes.
 * - A 401 or 403 counts only when it came from Cloudflare's edge (a CF-Ray
 *   header or Server: cloudflare) and looks like Access wrote it: a
 *   WWW-Authenticate header naming cloudflare-access or cloudflareaccess.com,
 *   an HTML page titled "Cloudflare Access", a JSON body with both ray_id and
 *   aud, or a cloudflare-access-protected-resource metadata URL.
 *
 * An Access 401 means a missing or invalid token (login_required), and an
 * Access 403 means the policy said no (denied). Anything else, including your
 * own server's 401 or 403 passed through Cloudflare, is left alone.
 */
export const defaultDetector: Detector = async (res, url) => {
  const status = res.status;
  const ray = res.headers.get('cf-ray') ?? undefined;
  if (status >= 300 && status <= 399) {
    const loc = res.headers.get('location');
    if (!loc) return undefined;
    let target: URL;
    try {
      target = new URL(loc, url);
    } catch {
      return undefined;
    }
    if (!isLoginUrl(target)) return undefined;
    return { loginUrl: target, reason: 'login_required', status, ray };
  }
  if ((status === 401 || status === 403) && (await isAccessResponse(res))) {
    return { loginUrl: undefined, reason: status === 401 ? 'login_required' : 'denied', status, ray };
  }
  return undefined;
};

/**
 * Reports whether u is a Cloudflare Access login page:
 * https://<team>.cloudflareaccess.com/... (or .org) or any
 * /cdn-cgi/access/login path.
 */
export function isLoginUrl(u: URL): boolean {
  const h = normalizeHost(u.hostname);
  if (h.endsWith('.cloudflareaccess.com') || h.endsWith('.cloudflareaccess.org')) return true;
  return u.pathname.startsWith('/cdn-cgi/access/login');
}

const PEEK_BYTES = 16 << 10;

/**
 * Reports whether a 401 or 403 response was written by Cloudflare Access
 * rather than passed through from your server. See defaultDetector for the
 * rules. Reads up to 16 KB of a clone of the body; the original body is left
 * untouched.
 */
export async function isAccessResponse(res: Response): Promise<boolean> {
  const server = res.headers.get('server') ?? '';
  if (!res.headers.get('cf-ray') && server.toLowerCase() !== 'cloudflare') return false;
  const wa = (res.headers.get('www-authenticate') ?? '').toLowerCase();
  if (wa.includes('cloudflare-access') || wa.includes('cloudflareaccess.com')) return true;
  const mt = (res.headers.get('content-type') ?? '').split(';')[0]!.trim().toLowerCase();
  const isJSON = mt === 'application/json' || mt.endsWith('+json');
  const isHTML = mt === 'text/html' || mt === 'application/xhtml+xml';
  if ((!isJSON && !isHTML) || !res.body || res.bodyUsed) return false;
  const snippet = await peek(res, PEEK_BYTES);
  if (isJSON) {
    return (
      (/"ray_id"\s*:/.test(snippet) && /"aud"\s*:/.test(snippet)) ||
      snippet.includes('cloudflare-access-protected-resource')
    );
  }
  const m = /<title[^>]*>([^<]*)<\/title>/i.exec(snippet);
  return m !== null && m[1]!.toLowerCase().includes('cloudflare access');
}

async function peek(res: Response, n: number): Promise<string> {
  const body = res.clone().body;
  if (!body) return '';
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (total < n) {
      const { done, value } = await reader.read();
      if (done || !value) break;
      chunks.push(value);
      total += value.byteLength;
    }
  } catch {
    // A broken body is not an Access page.
  } finally {
    reader.cancel().catch(() => {});
  }
  const buf = new Uint8Array(Math.min(total, n));
  let off = 0;
  for (const c of chunks) {
    if (off >= buf.length) break;
    const part = c.subarray(0, buf.length - off);
    buf.set(part, off);
    off += part.byteLength;
  }
  return new TextDecoder().decode(buf);
}
