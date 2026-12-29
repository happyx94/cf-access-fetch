// Copyright 2026 happyx94
// SPDX-License-Identifier: Apache-2.0

/** @internal */
export function normalizeHost(h: string): string {
  let s = h.toLowerCase();
  if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1);
  return s.endsWith('.') ? s.slice(0, -1) : s;
}

/**
 * Decides which hosts get credentials.
 *
 * - "app.example.com" matches exactly that host.
 * - "*.example.com" matches any subdomain ("a.example.com", "a.b.example.com")
 *   but not "example.com" itself.
 *
 * Matching ignores case and the port.
 * @internal
 */
export class HostMatcher {
  private readonly exact = new Set<string>();
  private readonly suffixes: string[] = [];

  constructor(patterns: readonly string[]) {
    for (const raw of patterns) {
      const p = normalizePattern(raw);
      if (p.startsWith('*.')) this.suffixes.push(p.slice(1));
      else this.exact.add(p);
    }
  }

  get empty(): boolean {
    return this.exact.size === 0 && this.suffixes.length === 0;
  }

  match(host: string): boolean {
    const h = normalizeHost(host);
    if (h === '') return false;
    if (this.exact.has(h)) return true;
    return this.suffixes.some((s) => h.length > s.length && h.endsWith(s));
  }

  toString(): string {
    return [...[...this.exact].sort(), ...this.suffixes.map((s) => '*' + s)].join(',');
  }
}

function normalizePattern(raw: string): string {
  if (typeof raw !== 'string') throw new TypeError('cf-access-fetch: host patterns must be strings');
  const p = normalizeHost(raw.trim());
  if (p === '') throw new TypeError('cf-access-fetch: empty host pattern');
  if (/[/:@?#[\] ]/.test(p)) {
    throw new TypeError(
      `cf-access-fetch: host pattern ${JSON.stringify(raw)} must be a bare host name like app.example.com or *.example.com (no scheme, port or path)`,
    );
  }
  const body = p.startsWith('*.') ? p.slice(2) : p;
  const wildcard = body !== p;
  if (body === '' || body.includes('*')) {
    throw new TypeError(`cf-access-fetch: host pattern ${JSON.stringify(raw)}: only one leading "*." wildcard is supported`);
  }
  if (wildcard && !body.includes('.')) {
    throw new TypeError(`cf-access-fetch: host pattern ${JSON.stringify(raw)}: a wildcard needs a domain with at least one dot`);
  }
  if (body.startsWith('.') || body.includes('..')) {
    throw new TypeError(`cf-access-fetch: invalid host pattern ${JSON.stringify(raw)}`);
  }
  if (!/^[a-z0-9._-]+$/.test(body)) {
    throw new TypeError(
      `cf-access-fetch: invalid host pattern ${JSON.stringify(raw)} (use the punycode xn-- form for non-ASCII names)`,
    );
  }
  return p;
}
