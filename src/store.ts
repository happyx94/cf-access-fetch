// Copyright 2026 happyx94
// SPDX-License-Identifier: Apache-2.0

import { MASK } from './redact.js';
import { headerSafe, type Token } from './token.js';

/**
 * A Cloudflare Access service token, sent as the CF-Access-Client-Id and
 * CF-Access-Client-Secret request headers.
 */
export interface ServiceToken {
  readonly clientId: string;
  readonly clientSecret: string;
}

/** Throws a TypeError unless both values are set and safe to put in an HTTP header. */
export function validateServiceToken(t: ServiceToken): void {
  if (!t || typeof t.clientId !== 'string' || typeof t.clientSecret !== 'string' || !t.clientId || !t.clientSecret) {
    throw new TypeError('cf-access-fetch: service token needs both a client ID and a client secret');
  }
  if (!headerSafe(t.clientId)) {
    throw new TypeError('cf-access-fetch: service token client ID has characters that are not allowed in an HTTP header');
  }
  if (!headerSafe(t.clientSecret)) {
    throw new TypeError(
      'cf-access-fetch: service token client secret has characters that are not allowed in an HTTP header',
    );
  }
}

/** Describes a service token with the secret masked, for logging. */
export function describeServiceToken(t: ServiceToken): string {
  return `ServiceToken{clientId: ${t.clientId}, clientSecret: ${MASK}}`;
}

/** Environment variables read by serviceTokenFromEnv. */
export const ENV_CLIENT_ID = 'CF_ACCESS_CLIENT_ID';
export const ENV_CLIENT_SECRET = 'CF_ACCESS_CLIENT_SECRET';

/**
 * Reads CF_ACCESS_CLIENT_ID and CF_ACCESS_CLIENT_SECRET from env (process.env
 * when omitted; pass the env binding in a Worker). Returns undefined when
 * either is unset or empty. Surrounding whitespace is trimmed, since values
 * pasted into env files often carry a trailing newline.
 */
export function serviceTokenFromEnv(env?: Record<string, string | undefined>): ServiceToken | undefined {
  const e = env ?? (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env ?? {};
  const clientId = (e[ENV_CLIENT_ID] ?? '').trim();
  const clientSecret = (e[ENV_CLIENT_SECRET] ?? '').trim();
  if (!clientId || !clientSecret) return undefined;
  return { clientId, clientSecret };
}

/**
 * Keeps the application Token for each host. Hosts are passed in lower case.
 * Methods may return a Promise, so a Workers KV or file backed store works.
 *
 * If you persist tokens, keep them somewhere private: a token is as good as a
 * sign-in until it expires.
 */
export interface TokenStore {
  get(host: string): Token | undefined | Promise<Token | undefined>;
  set(host: string, token: Token): void | Promise<void>;
  delete(host: string): void | Promise<void>;
}

/** A TokenStore that keeps tokens in memory only. */
export class MemoryStore implements TokenStore {
  readonly #m = new Map<string, Token>();

  get(host: string): Token | undefined {
    return this.#m.get(host.toLowerCase());
  }

  set(host: string, token: Token): void {
    this.#m.set(host.toLowerCase(), token);
  }

  delete(host: string): void {
    this.#m.delete(host.toLowerCase());
  }

  /** Forgets every token. */
  clear(): void {
    this.#m.clear();
  }

  /** Lists the hosts that have a token, never the tokens. */
  toString(): string {
    return `MemoryStore{${[...this.#m.keys()].sort().join(',')}}`;
  }
}
