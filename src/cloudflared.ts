// Copyright 2026 happyx94
// SPDX-License-Identifier: Apache-2.0

// Node, Bun and Deno only: runs the cloudflared command. Import it from
// "cf-access-fetch/cloudflared" so Worker bundles never see node:child_process.

import type { LoginFunction } from './access.js';
import { MASK } from './redact.js';
import { DEFAULT_EXPIRY_SKEW_MS, jwtLike, type Token } from './token.js';

export interface CloudflaredOptions {
  /** Path to the cloudflared binary. Defaults to "cloudflared" on PATH. */
  path?: string;
  /**
   * Receives what `cloudflared access login` prints, including the sign-in
   * URL to open if no browser could be started. JWTs are masked. Defaults to
   * dropping it.
   */
  output?: (line: string) => void;
}

/** Thrown by cloudflaredToken when cloudflared has no saved token for the application. */
export class NoCloudflaredTokenError extends Error {
  override readonly name = 'NoCloudflaredTokenError';
}

/**
 * Returns the token cloudflared saved for appUrl (`cloudflared access token
 * -app=<url>`), or throws NoCloudflaredTokenError when there isn't one.
 */
export async function cloudflaredToken(
  appUrl: string,
  options: CloudflaredOptions = {},
  signal?: AbortSignal,
): Promise<Token> {
  checkAppUrl(appUrl);
  const r = await run(options.path ?? 'cloudflared', ['access', 'token', '-app=' + appUrl], signal);
  if (r.code !== 0) throw new NoCloudflaredTokenError(`cf-access-fetch: cloudflared has no token for this application (${lastLine(r.stderr)})`);
  const t = jwtLike(r.stdout.trim());
  if (!t) throw new NoCloudflaredTokenError('cf-access-fetch: cloudflared has no token for this application (cloudflared printed no token)');
  return t;
}

/** Runs `cloudflared access login <url>`, which opens a browser and waits for the sign-in. */
export async function cloudflaredLogin(
  appUrl: string,
  options: CloudflaredOptions = {},
  signal?: AbortSignal,
): Promise<void> {
  checkAppUrl(appUrl);
  const r = await run(options.path ?? 'cloudflared', ['access', 'login', appUrl], signal, options.output);
  if (r.code !== 0) {
    throw new Error(`cf-access-fetch: cloudflared access login failed (exit ${r.code}): ${lastLine(r.stderr)}`);
  }
}

/**
 * A login function for createAccess. It reuses a token cloudflared already
 * has, or runs `cloudflared access login` and then reads the new token.
 *
 * A saved token is handed out once per application. If Access refuses it
 * anyway (revoked, or the session was cut short), that request fails, and on
 * the next sign-in `cloudflared access login` runs: it checks the token with
 * Access, drops it if refused and opens the browser, or just returns if it
 * still works. The record is kept per call to cloudflared(), so use one per
 * Access.
 */
export function cloudflared(options: CloudflaredOptions = {}): LoginFunction {
  // The last token handed out per application.
  const handedOut = new Map<string, string>();
  return async (challenge, { signal }) => {
    const scheme = challenge.url.protocol === 'http:' || challenge.url.protocol === 'ws:' ? 'http:' : 'https:';
    const app = `${scheme}//${challenge.url.host}`;
    try {
      const t = await cloudflaredToken(app, options, signal);
      if (!t.expired(Date.now(), DEFAULT_EXPIRY_SKEW_MS) && handedOut.get(app) !== t.jwt) {
        handedOut.set(app, t.jwt);
        return t;
      }
    } catch (e) {
      if (!(e instanceof NoCloudflaredTokenError)) throw e;
    }
    await cloudflaredLogin(app, options, signal);
    const t = await cloudflaredToken(app, options, signal);
    handedOut.set(app, t.jwt);
    return t;
  };
}

function checkAppUrl(appUrl: string): void {
  let ok = false;
  try {
    const u = new URL(appUrl);
    ok = (u.protocol === 'https:' || u.protocol === 'http:') && u.host !== '' && !appUrl.startsWith('-');
  } catch {
    ok = false;
  }
  if (!ok) throw new TypeError(`cf-access-fetch: ${JSON.stringify(appUrl)} is not an application URL like https://app.example.com`);
}

const JWT_RE = /eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/g;

/** @internal */
export function redactJwts(s: string): string {
  return s.replace(JWT_RE, MASK);
}

function lastLine(s: string): string {
  let t = s.trim();
  const i = t.lastIndexOf('\n');
  if (i >= 0) t = t.slice(i + 1);
  if (t.length > 200) t = t.slice(0, 200);
  return t === '' ? 'no output' : redactJwts(t);
}

// Kept as a variable so type checking and Worker bundlers don't need Node's types.
const CHILD_PROCESS = 'node:child_process';

interface Stream {
  setEncoding(enc: string): void;
  on(ev: 'data', fn: (chunk: string) => void): void;
}
interface Child {
  stdout: Stream | null;
  stderr: Stream | null;
  on(ev: 'error', fn: (e: Error & { code?: string }) => void): void;
  on(ev: 'close', fn: (code: number | null) => void): void;
}
type SpawnFn = (
  cmd: string,
  args: string[],
  opts: { stdio: [string, string, string]; signal?: AbortSignal; windowsHide?: boolean },
) => Child;

interface RunResult {
  code: number;
  stdout: string;
  stderr: string;
}

async function run(
  cmd: string,
  args: string[],
  signal: AbortSignal | undefined,
  output?: (line: string) => void,
): Promise<RunResult> {
  const { spawn } = (await import(CHILD_PROCESS)) as { spawn: SpawnFn };
  signal?.throwIfAborted();
  return new Promise<RunResult>((resolve, reject) => {
    const child = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'pipe'], signal, windowsHide: true });
    let stdout = '';
    let stderr = '';
    const pending = { out: '', err: '' };
    const emit = (which: 'out' | 'err', chunk: string, end = false) => {
      if (!output) return;
      pending[which] += chunk;
      const lines = pending[which].split('\n');
      pending[which] = end ? '' : lines.pop()!;
      for (const l of lines) if (l !== '' || !end) output(redactJwts(l.replace(/\r$/, '')));
    };
    child.stdout!.setEncoding('utf8');
    child.stderr!.setEncoding('utf8');
    child.stdout!.on('data', (c: string) => {
      if (stdout.length < 1 << 20) stdout += c;
      emit('out', c);
    });
    child.stderr!.on('data', (c: string) => {
      if (stderr.length < 1 << 20) stderr += c;
      emit('err', c);
    });
    child.on('error', (e) => {
      if (signal?.aborted) return reject(signal.reason);
      reject(new Error(`cf-access-fetch: running cloudflared: ${e.code === 'ENOENT' ? 'not found' : e.message}`));
    });
    child.on('close', (code) => {
      if (signal?.aborted) return reject(signal.reason);
      emit('out', '', true);
      emit('err', '', true);
      resolve({ code: code ?? 1, stdout, stderr });
    });
  });
}
