// Copyright 2026 happyx94
// SPDX-License-Identifier: Apache-2.0

export { Access, createAccess } from './access.js';
export type { AccessOptions, FetchLike, HostServiceToken, LoginFunction } from './access.js';
export {
  AccessError,
  defaultDetector,
  describeChallenge,
  isAccessError,
  isAccessResponse,
  isLoginUrl,
  loginFixable,
} from './challenge.js';
export type { Challenge, Detector, Reason } from './challenge.js';
export {
  HEADER_CLIENT_ID,
  HEADER_CLIENT_SECRET,
  HEADER_TOKEN,
  isSensitiveHeader,
  MASK,
  redactHeaders,
  redactUrl,
  SENSITIVE_HEADERS,
} from './redact.js';
export {
  describeServiceToken,
  ENV_CLIENT_ID,
  ENV_CLIENT_SECRET,
  MemoryStore,
  serviceTokenFromEnv,
  serviceTokenHeaderValue,
  validateServiceToken,
} from './store.js';
export type { ServiceToken, TokenStore } from './store.js';
export { COOKIE_NAME, DEFAULT_EXPIRY_SKEW_MS, Token, tokenFromCookieHeader } from './token.js';
