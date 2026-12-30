// Copyright 2026 happyx94
// SPDX-License-Identifier: Apache-2.0

/** Replaces secret values in everything this package prints. */
export const MASK = 'REDACTED';

/** Header names Cloudflare Access reads. */
export const HEADER_CLIENT_ID = 'CF-Access-Client-Id';
export const HEADER_CLIENT_SECRET = 'CF-Access-Client-Secret';
/** Carries the application token. cloudflared sends it this way. */
export const HEADER_TOKEN = 'cf-access-token';

/**
 * Headers whose values should never be logged: the service token secret, the
 * application token in header and cookie form, the JWT Access forwards to the
 * origin, cookies in general, and Authorization.
 */
export const SENSITIVE_HEADERS: readonly string[] = Object.freeze([
  HEADER_CLIENT_SECRET,
  HEADER_TOKEN,
  'Cf-Access-Jwt-Assertion',
  'Cookie',
  'Set-Cookie',
  'Authorization',
  'Proxy-Authorization',
]);

/** Reports whether name is in SENSITIVE_HEADERS, ignoring case. */
export function isSensitiveHeader(name: string): boolean {
  const n = name.toLowerCase();
  return SENSITIVE_HEADERS.some((s) => s.toLowerCase() === n);
}

/**
 * Returns a plain object copy of headers with sensitive values replaced by
 * MASK, for logging. A value that carries a service token in single-header
 * form is masked under any header name.
 */
export function redactHeaders(headers: ConstructorParameters<typeof Headers>[0]): Record<string, string> {
  const out: Record<string, string> = {};
  new Headers(headers).forEach((v, k) => {
    out[k] = isSensitiveHeader(k) || carriesServiceToken(v) ? MASK : v;
  });
  return out;
}

/**
 * Returns u as a string with any password and every query value replaced by
 * MASK (a query part with no "=" is replaced whole), and the fragment dropped.
 * Access login URLs carry signed metadata and redirect targets in the query,
 * and apps sometimes put tokens there too.
 */
export function redactUrl(u: string | URL): string {
  let url: URL;
  try {
    url = new URL(String(u));
  } catch {
    return MASK;
  }
  url.hash = '';
  if (url.password) url.password = MASK;
  if (url.search.length > 1) {
    const parts = url.search
      .slice(1)
      .split('&')
      .map((p) => {
        const i = p.indexOf('=');
        if (i >= 0) return p.slice(0, i) + '=' + MASK;
        return p === '' ? p : MASK;
      });
    url.search = '?' + parts.join('&');
  }
  return url.toString();
}

/** Reports whether a header value holds a service token in single-header form. */
export function carriesServiceToken(value: string): boolean {
  return /cf-access-client-secret/i.test(value);
}
