import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  isLoginUrl,
  redactHeaders,
  redactUrl,
  serviceTokenFromEnv,
  Token,
  tokenFromCookieHeader,
  AccessError,
  describeChallenge,
} from 'cf-access-fetch';
import { cloudflared, cloudflaredToken, cloudflaredLogin, NoCloudflaredTokenError } from 'cf-access-fetch/cloudflared';
import { jwt, NOW, sec } from './helpers.mjs';

test('Token reads claims without checking the signature', () => {
  const t = new Token(jwt({ exp: sec(NOW) + 60, iat: sec(NOW), email: 'a@example.com' }));
  assert.equal(t.expiresAt.getTime(), (sec(NOW) + 60) * 1000);
  assert.equal(t.issuedAt.getTime(), sec(NOW) * 1000);
  assert.equal(t.email, 'a@example.com');
  assert.equal(t.expired(NOW, 0), false);
  assert.equal(t.expired(NOW, 30_000), false);
  assert.equal(t.expired(NOW + 31_000, 30_000), true);
  const opaque = new Token('not-a-jwt');
  assert.equal(opaque.expiresAt, undefined);
  assert.equal(opaque.expired(NOW + 1e12), false);
  assert.equal(new Token(jwt({ exp: 'soon' })).expiresAt, undefined);
  assert.equal(new Token(jwt({ exp: 1e12 })).expiresAt, undefined);
  assert.equal(new Token(' a.b.c\n').jwt, 'a.b.c');
  assert.throws(() => new Token(''), /empty/);
  assert.throws(() => new Token('a;b'), /not allowed/);
  assert.throws(() => new Token('a b'), /not allowed/);
});

test('tokenFromCookieHeader', () => {
  const v = jwt({ exp: 1 });
  assert.equal(tokenFromCookieHeader(`a=b; CF_Authorization=${v}; c=d`).jwt, v);
  assert.equal(tokenFromCookieHeader(`CF_Authorization="${v}"`).jwt, v);
  assert.equal(tokenFromCookieHeader('CF_Authorization=opaque'), undefined);
  assert.equal(tokenFromCookieHeader('cf_authorization=' + v), undefined);
  assert.equal(tokenFromCookieHeader(null), undefined);
});

test('serviceTokenFromEnv', () => {
  assert.deepEqual(serviceTokenFromEnv({ CF_ACCESS_CLIENT_ID: ' id.access\n', CF_ACCESS_CLIENT_SECRET: 's\n' }), {
    clientId: 'id.access',
    clientSecret: 's',
  });
  assert.equal(serviceTokenFromEnv({ CF_ACCESS_CLIENT_ID: 'id' }), undefined);
  assert.equal(serviceTokenFromEnv({}), undefined);
});

test('redactUrl and redactHeaders', () => {
  assert.equal(
    redactUrl('https://u:pw@app.example.com/p?a=1&flag&b=2#frag'),
    'https://u:REDACTED@app.example.com/p?a=REDACTED&REDACTED&b=REDACTED',
  );
  assert.equal(redactUrl('https://app.example.com/p'), 'https://app.example.com/p');
  assert.equal(redactUrl('not a url'), 'REDACTED');
  assert.deepEqual(
    redactHeaders({ 'CF-Access-Client-Id': 'id', 'CF-Access-Client-Secret': 's', Cookie: 'c', 'X-A': '1' }),
    { 'cf-access-client-id': 'id', 'cf-access-client-secret': 'REDACTED', cookie: 'REDACTED', 'x-a': '1' },
  );
});

test('isLoginUrl', () => {
  assert.equal(isLoginUrl(new URL('https://team.cloudflareaccess.com/cdn-cgi/access/login/x')), true);
  assert.equal(isLoginUrl(new URL('https://TEAM.cloudflareaccess.org/')), true);
  assert.equal(isLoginUrl(new URL('https://app.example.com/cdn-cgi/access/login/app')), true);
  assert.equal(isLoginUrl(new URL('https://cloudflareaccess.com.evil.test/')), false);
  assert.equal(isLoginUrl(new URL('https://app.example.com/login')), false);
});

test('error text and describeChallenge', () => {
  const ch = {
    host: 'app.example.com',
    url: new URL('https://app.example.com/x?k=secret'),
    loginUrl: new URL('https://t.cloudflareaccess.com/l?meta=signed'),
    reason: 'token_expired',
    status: 302,
    ray: 'r1',
  };
  assert.equal(new AccessError(ch).message, 'cf-access-fetch: Cloudflare Access sign-in required for app.example.com (token expired)');
  assert.equal(
    new AccessError({ ...ch, reason: 'denied', status: 403 }).message,
    'cf-access-fetch: Cloudflare Access denied the request to app.example.com (denied, HTTP 403)',
  );
  const d = describeChallenge(ch);
  assert.doesNotMatch(d, /secret|signed/);
  assert.match(d, /reason: token_expired/);
});

const posix = process.platform !== 'win32';

function fakeCloudflared(script) {
  const dir = mkdtempSync(join(tmpdir(), 'cfaf-'));
  const bin = join(dir, 'cloudflared');
  writeFileSync(bin, `#!${process.execPath}\n${script}\n`);
  chmodSync(bin, 0o755);
  return { bin, dir, done: () => rmSync(dir, { recursive: true, force: true }) };
}

test('cloudflaredToken and missing token', { skip: !posix }, async () => {
  const good = jwt({ exp: sec(Date.now()) + 3600 });
  const f = fakeCloudflared(`
const a = process.argv.slice(2);
if (a[0] === 'access' && a[1] === 'token' && a[2] === '-app=https://app.example.com') { console.log(${JSON.stringify(good)}); process.exit(0); }
console.error('Unable to find token for provided application. ${good}'); process.exit(1);`);
  try {
    assert.equal((await cloudflaredToken('https://app.example.com', { path: f.bin })).jwt, good);
    const err = await cloudflaredToken('https://other.example.com', { path: f.bin }).catch((e) => e);
    assert.ok(err instanceof NoCloudflaredTokenError);
    assert.match(err.message, /Unable to find token/);
    assert.doesNotMatch(err.message, new RegExp(good.split('.')[1]));
    await assert.rejects(cloudflaredToken('-app=x', { path: f.bin }), /not an application URL/);
  } finally {
    f.done();
  }
});

test('cloudflaredLogin keeps the token off output', { skip: !posix }, async () => {
  const tok = jwt({ exp: 1 });
  const f = fakeCloudflared(`
console.log('Please open the following URL: https://team.cloudflareaccess.com/cdn-cgi/access/cli?x=1');
console.log('Successfully fetched your token:');
console.log(${JSON.stringify(tok)});
process.stdout.write('no newline at end');`);
  try {
    const lines = [];
    await cloudflaredLogin('https://app.example.com', { path: f.bin, output: (l) => lines.push(l) });
    assert.ok(lines.some((l) => l.includes('cdn-cgi/access/cli')));
    assert.ok(lines.includes('REDACTED'));
    assert.ok(lines.includes('no newline at end'));
    assert.doesNotMatch(lines.join('\n'), new RegExp(tok.split('.')[1]));
  } finally {
    f.done();
  }
});

// Like the real cloudflared: `access token` prints the saved token, and
// `access login` keeps a saved token the edge still accepts (the one in
// VALID) or else signs in and saves NEXT. A saved token is dropped once the
// current Unix second is past its exp. Every call is logged to `calls`.
const FAKE_SAVED = `
const fs = require('node:fs'); const path = require('node:path');
const dir = path.dirname(process.argv[1]);
const saved = path.join(dir, 'saved');
const a = process.argv.slice(2);
const log = (l) => fs.appendFileSync(path.join(dir, 'calls'), l + '\\n');
log(a[1] + ' ' + a[2]);
const expOf = (j) => { try { return JSON.parse(Buffer.from(j.split('.')[1], 'base64url')).exp; } catch { return undefined; } };
if (fs.existsSync(saved)) { const e = expOf(fs.readFileSync(saved, 'utf8')); if (e !== undefined && Math.floor(Date.now() / 1000) > e) fs.rmSync(saved); }
if (a[1] === 'login') {
  if (!fs.existsSync(saved) || fs.readFileSync(saved, 'utf8') !== process.env.VALID) { log('browser'); fs.writeFileSync(saved, process.env.NEXT); }
  process.exit(0);
}
if (a[1] === 'token') { if (fs.existsSync(saved)) { console.log(fs.readFileSync(saved, 'utf8')); process.exit(0); } console.error('no token'); process.exit(1); }
process.exit(2);`;

function withEnv(vars, fn) {
  const old = {};
  for (const k of Object.keys(vars)) {
    old[k] = process.env[k];
    process.env[k] = vars[k];
  }
  return fn().finally(() => {
    for (const k of Object.keys(vars)) {
      if (old[k] === undefined) delete process.env[k];
      else process.env[k] = old[k];
    }
  });
}

const chFor = (u) => ({ host: new URL(u).hostname, url: new URL(u), reason: 'login_required', status: 302 });

test('cloudflared() runs cloudflared access login before reading the token', { skip: !posix }, async () => {
  const good = jwt({ exp: sec(Date.now()) + 3600 });
  const f = fakeCloudflared(FAKE_SAVED);
  try {
    await withEnv({ VALID: good, NEXT: good }, async () => {
      const login = cloudflared({ path: f.bin });
      // No saved token: login signs in, then the token is read.
      assert.equal((await login(chFor('https://app.example.com/api'), { signal: undefined })).jwt, good);
      // Saved and still accepted: login runs again (cloudflared checks it with
      // Access) and no browser opens.
      assert.equal((await login(chFor('https://app.example.com/api'), { signal: undefined })).jwt, good);
      await login(chFor('https://b.example.com:8443/'), { signal: undefined });
    });
    assert.equal(
      readFileSync(join(f.dir, 'calls'), 'utf8'),
      [
        'login https://app.example.com',
        'browser',
        'token -app=https://app.example.com',
        'login https://app.example.com',
        'token -app=https://app.example.com',
        'login https://b.example.com:8443',
        'token -app=https://b.example.com:8443',
        '',
      ].join('\n'),
    );
  } finally {
    f.done();
  }
});

test('a new cloudflared() does not hand back a saved token Access refuses', { skip: !posix }, async () => {
  // A short-lived CLI: every run is a new process, so a new cloudflared().
  const refused = jwt({ exp: sec(Date.now()) + 3600, n: 1 });
  const fresh = jwt({ exp: sec(Date.now()) + 3600, n: 2 });
  const f = fakeCloudflared(FAKE_SAVED);
  writeFileSync(join(f.dir, 'saved'), refused);
  try {
    await withEnv({ VALID: fresh, NEXT: fresh }, async () => {
      const t = await cloudflared({ path: f.bin })(chFor('https://app.example.com/'), { signal: undefined });
      assert.equal(t.jwt, fresh);
    });
    assert.equal(
      readFileSync(join(f.dir, 'calls'), 'utf8'),
      ['login https://app.example.com', 'browser', 'token -app=https://app.example.com', ''].join('\n'),
    );
  } finally {
    f.done();
  }
});

test('cloudflared() waits out a token about to expire and gets a new one', { skip: !posix }, async () => {
  // Access still accepts the saved token, but it runs out in about 2s.
  const near = jwt({ exp: sec(Date.now()) + 3, n: 1 });
  const fresh = jwt({ exp: sec(Date.now()) + 3600, n: 2 });
  const f = fakeCloudflared(FAKE_SAVED);
  writeFileSync(join(f.dir, 'saved'), near);
  try {
    const start = Date.now();
    await withEnv({ VALID: near, NEXT: fresh }, async () => {
      const t = await cloudflared({ path: f.bin })(chFor('https://app.example.com/'), { signal: undefined });
      assert.equal(t.jwt, fresh, 'got the token that was about to expire');
    });
    assert.ok(Date.now() - start < 10_000);
    assert.equal(
      readFileSync(join(f.dir, 'calls'), 'utf8'),
      [
        'login https://app.example.com',
        'token -app=https://app.example.com',
        'login https://app.example.com',
        'browser',
        'token -app=https://app.example.com',
        '',
      ].join('\n'),
    );
  } finally {
    f.done();
  }
});

test('cloudflared() near-expiry wait honors the signal', { skip: !posix }, async () => {
  const near = jwt({ exp: sec(Date.now()) + 4 });
  const f = fakeCloudflared(FAKE_SAVED);
  writeFileSync(join(f.dir, 'saved'), near);
  try {
    await withEnv({ VALID: near, NEXT: near }, async () => {
      // Abort once the token has been read, while the wait is on.
      const ctl = new AbortController();
      const calls = join(f.dir, 'calls');
      const poll = setInterval(() => {
        if (existsSync(calls) && readFileSync(calls, 'utf8').includes('token -app=')) {
          clearInterval(poll);
          setTimeout(() => ctl.abort(new Error('gave up')), 200);
        }
      }, 20);
      const err = await cloudflared({ path: f.bin })(chFor('https://app.example.com/'), { signal: ctl.signal })
        .catch((e) => e)
        .finally(() => clearInterval(poll));
      assert.equal(err?.message, 'gave up');
    });
    // The signal ended the wait, not the first login or token run.
    assert.equal(
      readFileSync(join(f.dir, 'calls'), 'utf8'),
      ['login https://app.example.com', 'token -app=https://app.example.com', ''].join('\n'),
    );
  } finally {
    f.done();
  }
});

test('missing cloudflared binary', async () => {
  const err = await cloudflaredToken('https://app.example.com', { path: join(tmpdir(), 'no-such-cloudflared-bin') }).catch((e) => e);
  assert.match(err.message, /running cloudflared: not found/);
});
