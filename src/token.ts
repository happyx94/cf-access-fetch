// Copyright 2026 happyx94
// SPDX-License-Identifier: Apache-2.0

import { MASK } from './redact.js';

/** The cookie Cloudflare Access keeps the application token in. */
export const COOKIE_NAME = 'CF_Authorization';

/** How long before its exp claim a Token counts as expired, in milliseconds. */
export const DEFAULT_EXPIRY_SKEW_MS = 30_000;

/**
 * A Cloudflare Access application token: the JWT that Access puts in the
 * CF_Authorization cookie after a sign-in, or that `cloudflared access token`
 * prints.
 *
 * The claims are read without checking the signature. That is on purpose: a
 * client only needs exp to know when to sign in again, and Cloudflare checks
 * the token on every request. Never use these claims to make an authorization
 * decision on a server.
 *
 * toString, toJSON and Node's util.inspect never show the JWT.
 */
export class Token {
  readonly #jwt: string;
  /** The exp claim, or undefined when there is none. */
  readonly expiresAt: Date | undefined;
  /** The iat claim, or undefined. */
  readonly issuedAt: Date | undefined;
  /** The email claim. Tokens from a service token sign-in have none. */
  readonly email: string | undefined;

  /**
   * Wraps a JWT. Throws only when the value can't be sent as a cookie or
   * header. A value that isn't a readable JWT is still accepted; it just has
   * no expiry.
   */
  constructor(jwt: string) {
    const v = typeof jwt === 'string' ? jwt.trim() : '';
    if (v === '') throw new TypeError('cf-access-fetch: empty token');
    if (!headerSafe(v) || /[;,"\\]/.test(v)) {
      throw new TypeError('cf-access-fetch: token has characters that are not allowed in a cookie value');
    }
    this.#jwt = v;
    const claims = readClaims(v);
    this.expiresAt = numericTime(claims?.['exp']);
    this.issuedAt = numericTime(claims?.['iat']);
    const email = claims?.['email'];
    this.email = typeof email === 'string' ? email : undefined;
  }

  /** The raw token. Treat it like a password. */
  get jwt(): string {
    return this.#jwt;
  }

  /**
   * Reports whether exp has passed at now, counting skewMs early. A token
   * without exp never expires here.
   */
  expired(now: Date | number = Date.now(), skewMs: number = DEFAULT_EXPIRY_SKEW_MS): boolean {
    if (this.expiresAt === undefined) return false;
    const t = typeof now === 'number' ? now : now.getTime();
    return t + skewMs >= this.expiresAt.getTime();
  }

  toString(): string {
    const exp = this.expiresAt ? this.expiresAt.toISOString() : 'none';
    return this.email
      ? `Token{email: ${this.email}, expires: ${exp}, jwt: ${MASK}}`
      : `Token{expires: ${exp}, jwt: ${MASK}}`;
  }

  toJSON(): { email?: string; expiresAt?: string; jwt: string } {
    return {
      ...(this.email ? { email: this.email } : {}),
      ...(this.expiresAt ? { expiresAt: this.expiresAt.toISOString() } : {}),
      jwt: MASK,
    };
  }
}

// Node's util.inspect (and console.log) print the masked form too.
Object.defineProperty(Token.prototype, Symbol.for('nodejs.util.inspect.custom'), {
  value(this: Token): string {
    return this.toString();
  },
});

/**
 * Reads the CF_Authorization value out of a Cookie header
 * ("a=b; CF_Authorization=...; c=d"). Returns undefined when the cookie is
 * missing or doesn't look like a JWT.
 */
export function tokenFromCookieHeader(header: string | null | undefined): Token | undefined {
  if (!header) return undefined;
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i < 0 || part.slice(0, i).trim() !== COOKIE_NAME) continue;
    return jwtLike(part.slice(i + 1).trim().replace(/^"|"$/g, ''));
  }
  return undefined;
}

/** @internal */
export function jwtLike(v: string): Token | undefined {
  if (v.split('.').length !== 3) return undefined;
  try {
    return new Token(v);
  } catch {
    return undefined;
  }
}

/** @internal */
export function headerSafe(v: string): boolean {
  return /^[\x21-\x7e]+$/.test(v);
}

function readClaims(jwt: string): Record<string, unknown> | undefined {
  const parts = jwt.split('.');
  if (parts.length !== 3 || !parts[1]) return undefined;
  try {
    const b64 = parts[1].replace(/=+$/, '').replace(/-/g, '+').replace(/_/g, '/');
    if (!/^[A-Za-z0-9+/]*$/.test(b64)) return undefined;
    const bin = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    const v: unknown = JSON.parse(new TextDecoder().decode(bytes));
    return v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

function numericTime(v: unknown): Date | undefined {
  if (typeof v !== 'number' || !Number.isFinite(v) || v <= 0 || v > 1e11) return undefined;
  return new Date(Math.round(v * 1000));
}
