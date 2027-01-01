import { test } from 'node:test';
import assert from 'node:assert/strict';
import { inspect } from 'node:util';
import {
  AccessError,
  createAccess,
  describeServiceToken,
  isAccessError,
  MemoryStore,
  redactHeaders,
  serviceTokenHeaderValue,
  Token,
  validateServiceToken,
} from 'cf-access-fetch';
import {
  access401,
  access403Html,
  fakeFetch,
  jwt,
  loginRedirect,
  NOW,
  ok,
  redirect,
  sec,
  ST,
} from './helpers.mjs';

const fresh = () => jwt({ exp: sec(NOW) + 3600, email: 'me@example.com' });

test('service token goes only to protected hosts', async () => {
  const f = fakeFetch(() => ok());
  const a = createAccess({ hosts: ['app.example.com'], serviceToken: ST, fetch: f });
  await a.fetch('https://app.example.com/api');
  await a.fetch('https://other.example.com/api');
  await a.fetch('https://app.example.com.evil.test/api');
  assert.equal(f.calls[0].headers['cf-access-client-id'], ST.clientId);
  assert.equal(f.calls[0].headers['cf-access-client-secret'], ST.clientSecret);
  for (const c of f.calls.slice(1)) {
    assert.equal(c.headers['cf-access-client-id'], undefined);
    assert.equal(c.headers['cf-access-client-secret'], undefined);
  }
});

test('wildcard, case and port', async () => {
  const f = fakeFetch(() => ok());
  const a = createAccess({ hosts: ['*.lab.example.com'], serviceToken: ST, fetch: f });
  await a.fetch('https://Grafana.LAB.example.com:8443/x');
  await a.fetch('https://a.b.lab.example.com/x');
  await a.fetch('https://lab.example.com/x');
  assert.equal(f.calls[0].headers['cf-access-client-id'], ST.clientId);
  assert.equal(f.calls[1].headers['cf-access-client-id'], ST.clientId);
  assert.equal(f.calls[2].headers['cf-access-client-id'], undefined);
  assert.equal(a.applies('https://x.lab.example.com.'), true);
});

test('no credentials over plain http unless allowed', async () => {
  const f = fakeFetch(() => ok());
  await createAccess({ hosts: ['app.example.com'], serviceToken: ST, fetch: f }).fetch('http://app.example.com/');
  assert.equal(f.calls[0].headers['cf-access-client-secret'], undefined);
  await createAccess({ hosts: ['app.example.com'], serviceToken: ST, fetch: f, allowInsecureHttp: true }).fetch(
    'http://app.example.com/',
  );
  assert.equal(f.calls[1].headers['cf-access-client-secret'], ST.clientSecret);
});

test('redirect to another host carries nothing', async () => {
  const f = fakeFetch((c) =>
    c.url.startsWith('https://app.example.com/') ? redirect('https://files.example.net/blob?sig=1') : ok('blob'),
  );
  const store = new MemoryStore();
  store.set('app.example.com', new Token(fresh()));
  const a = createAccess({ hosts: ['app.example.com'], serviceToken: ST, store, fetch: f, now: () => NOW });
  const res = await a.fetch('https://app.example.com/download', {
    headers: { authorization: 'Bearer mine', 'x-trace': 't1', cookie: 'a=b' },
  });
  assert.equal(await res.text(), 'blob');
  assert.equal(f.calls.length, 2);
  const hop = f.calls[1];
  assert.equal(hop.url, 'https://files.example.net/blob?sig=1');
  for (const k of ['cf-access-client-id', 'cf-access-client-secret', 'cf-access-token', 'authorization', 'cookie']) {
    assert.equal(hop.headers[k], undefined, k);
  }
  assert.equal(hop.headers['x-trace'], 't1');
  assert.equal(f.calls[0].headers['cf-access-token'], store.get('app.example.com').jwt);
});

test('caller set Access headers are dropped on a cross-host redirect too', async () => {
  const f = fakeFetch((c, i) => (i === 0 ? redirect('https://elsewhere.example.org/') : ok()));
  const a = createAccess({ hosts: ['app.example.com'], fetch: f });
  await a.fetch('https://app.example.com/', {
    headers: { 'CF-Access-Client-Id': 'mine.access', 'CF-Access-Client-Secret': 'mysecret', 'cf-access-token': 'x.y.z' },
  });
  assert.equal(f.calls[0].headers['cf-access-client-secret'], 'mysecret');
  assert.deepEqual(
    Object.keys(f.calls[1].headers).filter((k) => k.startsWith('cf-access')),
    [],
  );
});

test('same-host redirect keeps credentials and follows method rules', async () => {
  const f = fakeFetch((c, i) => {
    if (i === 0) return redirect('/new', 302);
    if (i === 1) return redirect('https://app.example.com/final', 307);
    return ok('done');
  });
  const a = createAccess({ hosts: ['app.example.com'], serviceToken: ST, fetch: f });
  const res = await a.fetch('https://app.example.com/old', {
    method: 'POST',
    body: 'payload',
    headers: { 'content-type': 'text/plain' },
  });
  assert.equal(await res.text(), 'done');
  assert.equal(f.calls[0].method, 'POST');
  assert.equal(f.calls[0].body, 'payload');
  assert.equal(f.calls[1].url, 'https://app.example.com/new');
  assert.equal(f.calls[1].method, 'GET');
  assert.equal(f.calls[1].body, null);
  assert.equal(f.calls[1].headers['content-type'], undefined);
  assert.equal(f.calls[2].method, 'GET');
  for (const c of f.calls) assert.equal(c.headers['cf-access-client-id'], ST.clientId);
});

test('307 keeps method and body', async () => {
  const f = fakeFetch((c, i) => (i === 0 ? redirect('/v2', 307) : ok()));
  const a = createAccess({ hosts: ['app.example.com'], serviceToken: ST, fetch: f });
  await a.fetch('https://app.example.com/v1', { method: 'PUT', body: new Uint8Array([1, 2, 3]) });
  assert.equal(f.calls[1].method, 'PUT');
  assert.equal(f.calls[1].body, '\x01\x02\x03');
});

test('responses reached through a redirect say redirected, like fetch', async () => {
  const f = fakeFetch((c) => (c.url.endsWith('/old') ? redirect('/new', 301) : ok('here')));
  const a = createAccess({ hosts: ['app.example.com'], serviceToken: ST, fetch: f });
  const moved = await a.fetch('https://app.example.com/old');
  const copy = moved.clone();
  assert.equal(copy.redirected, true);
  assert.equal(await copy.text(), 'here');
  assert.equal(await moved.text(), 'here');
  assert.equal(moved.redirected, true);
  assert.deepEqual(Object.keys(moved), []);
  const direct = await a.fetch('https://app.example.com/new');
  assert.equal(direct.redirected, false);
  const manual = await a.fetch('https://app.example.com/old', { redirect: 'manual' });
  assert.equal(manual.status, 301);
  assert.equal(manual.redirected, false);
});

test('a sign-in retry does not get an extra redirect past maxRedirects', async () => {
  const store = new MemoryStore();
  const f = fakeFetch((c) => (c.headers['cf-access-token'] ? redirect('/again') : loginRedirect()));
  const a = createAccess({
    hosts: ['app.example.com'],
    store,
    fetch: f,
    maxRedirects: 1,
    now: () => NOW,
    login: async () => fresh(),
  });
  await assert.rejects(a.fetch('https://app.example.com/'), /too many redirects/);
  // challenge, retry after sign-in, one followed redirect, then the limit
  assert.equal(f.calls.length, 3);
});

test('sign-in after a redirect keeps the redirect count and flag', async () => {
  const f = fakeFetch((c) => {
    if (c.url.endsWith('/start')) return redirect('/api');
    return c.headers['cf-access-token'] ? ok('in') : loginRedirect();
  });
  const a = createAccess({
    hosts: ['app.example.com'],
    store: new MemoryStore(),
    fetch: f,
    maxRedirects: 1,
    now: () => NOW,
    login: async () => fresh(),
  });
  const res = await a.fetch('https://app.example.com/start');
  assert.equal(await res.text(), 'in');
  assert.equal(res.redirected, true);
  assert.equal(f.calls.length, 3);
});

test('redirect modes and limits', async () => {
  const loop = fakeFetch(() => redirect('/again'));
  const a = createAccess({ hosts: ['app.example.com'], fetch: loop, maxRedirects: 3 });
  await assert.rejects(a.fetch('https://app.example.com/'), /too many redirects/);
  assert.equal(loop.calls.length, 4);

  const f = fakeFetch(() => redirect('/x'));
  const b = createAccess({ hosts: ['app.example.com'], fetch: f });
  const res = await b.fetch('https://app.example.com/', { redirect: 'manual' });
  assert.equal(res.status, 302);
  await assert.rejects(b.fetch('https://app.example.com/', { redirect: 'error' }), /redirect not allowed/);
});

test('login redirect becomes AccessError', async () => {
  const f = fakeFetch(() => loginRedirect());
  const a = createAccess({ hosts: ['app.example.com'], fetch: f });
  const err = await a.fetch('https://app.example.com/api?token=abc').catch((e) => e);
  assert.ok(err instanceof AccessError);
  assert.ok(isAccessError(err));
  assert.equal(err.code, 'CF_ACCESS_LOGIN_REQUIRED');
  assert.equal(err.loginRequired, true);
  assert.equal(err.challenge.reason, 'login_required');
  assert.equal(err.challenge.host, 'app.example.com');
  assert.equal(err.challenge.status, 302);
  assert.equal(err.challenge.ray, 'ray1-SEA');
  assert.equal(err.challenge.loginUrl.hostname, 'team.cloudflareaccess.com');
  assert.equal(err.challenge.url.href, 'https://app.example.com/api?token=abc');
  assert.doesNotMatch(err.message, /abc|kid=k1/);
});

test('same-host /cdn-cgi/access/login path is a challenge', async () => {
  const f = fakeFetch(() => redirect('/cdn-cgi/access/login/app.example.com?kid=1'));
  const a = createAccess({ hosts: ['app.example.com'], fetch: f });
  const err = await a.fetch('https://app.example.com/').catch((e) => e);
  assert.equal(err.challenge.loginUrl.pathname, '/cdn-cgi/access/login/app.example.com');
  assert.equal(f.calls.length, 1);
});

test('unprotected host login redirect is just a redirect', async () => {
  const f = fakeFetch((c, i) => (i === 0 ? loginRedirect('free.example.com') : ok('login page')));
  const a = createAccess({ hosts: ['app.example.com'], fetch: f });
  const res = await a.fetch('https://free.example.com/');
  assert.equal(await res.text(), 'login page');
});

test('rejected service token', async () => {
  const f = fakeFetch(() => loginRedirect());
  let ran = false;
  const a = createAccess({
    hosts: ['app.example.com'],
    serviceToken: ST,
    fetch: f,
    login: async () => {
      ran = true;
    },
  });
  const err = await a.fetch('https://app.example.com/').catch((e) => e);
  assert.equal(err.challenge.reason, 'service_token_rejected');
  assert.equal(err.code, 'CF_ACCESS_DENIED');
  assert.equal(ran, false);
  assert.doesNotMatch(err.message, /topsecret/);
});

test('Access 403 detection vs your own 403', async () => {
  const cases = [
    [access403Html(), 'denied'],
    [
      new Response('{"ray_id":"r","aud":"x"}', {
        status: 403,
        headers: { 'cf-ray': 'r', 'content-type': 'application/json' },
      }),
      'denied',
    ],
    [new Response('nope', { status: 403, headers: { 'cf-ray': 'r', 'content-type': 'text/plain' } }), null],
    [
      new Response('<title>Cloudflare Access</title>', { status: 403, headers: { 'content-type': 'text/html' } }),
      null,
    ],
    [
      new Response('<title>My app</title>', { status: 403, headers: { server: 'cloudflare', 'content-type': 'text/html' } }),
      null,
    ],
  ];
  for (const [res, want] of cases) {
    const f = fakeFetch(() => res);
    const a = createAccess({ hosts: ['app.example.com'], fetch: f });
    const out = await a.fetch('https://app.example.com/').then(
      (r) => r,
      (e) => e,
    );
    if (want === null) {
      assert.equal(out.status, 403);
      assert.ok((await out.text()).length > 0, 'body intact');
    } else {
      assert.ok(out instanceof AccessError);
      assert.equal(out.challenge.reason, want);
    }
  }
});

test('peeking keeps the whole body', async () => {
  const big = '<html><head><title>Mine</title></head>' + 'x'.repeat(40_000);
  const f = fakeFetch(() => new Response(big, { status: 403, headers: { 'cf-ray': 'r', 'content-type': 'text/html' } }));
  const a = createAccess({ hosts: ['app.example.com'], fetch: f });
  const res = await a.fetch('https://app.example.com/');
  assert.equal(await res.text(), big);
});

test('stored token placement: header and cookie', async () => {
  const t = fresh();
  const f = fakeFetch(() => ok());
  const s1 = new MemoryStore();
  s1.set('app.example.com', new Token(t));
  await createAccess({ hosts: ['app.example.com'], store: s1, fetch: f, now: () => NOW }).fetch('https://app.example.com/');
  assert.equal(f.calls[0].headers['cf-access-token'], t);
  assert.equal(f.calls[0].headers.cookie, undefined);

  const s2 = new MemoryStore();
  s2.set('app.example.com', new Token(t));
  const b = createAccess({ hosts: ['app.example.com'], store: s2, placement: 'cookie', fetch: f, now: () => NOW });
  await b.fetch('https://app.example.com/', { headers: { cookie: 'theme=dark' } });
  assert.equal(f.calls[1].headers.cookie, `theme=dark; CF_Authorization=${t}`);
  await b.fetch('https://app.example.com/', { headers: { cookie: `CF_Authorization=${jwt({ a: 1 })}` } });
  assert.equal(f.calls[2].headers.cookie, `CF_Authorization=${jwt({ a: 1 })}`, 'caller cookie wins');
});

test('expired token is dropped and reported', async () => {
  const store = new MemoryStore();
  store.set('app.example.com', new Token(jwt({ exp: sec(NOW) + 2 })));
  const f = fakeFetch(() => loginRedirect());
  const a = createAccess({ hosts: ['app.example.com'], store, fetch: f, now: () => NOW });
  const err = await a.fetch('https://app.example.com/').catch((e) => e);
  assert.equal(f.calls[0].headers['cf-access-token'], undefined);
  assert.equal(err.challenge.reason, 'token_expired');
  assert.equal(store.get('app.example.com'), undefined);
});

test('a token inside the expiry skew is left off but kept', async () => {
  const store = new MemoryStore();
  store.set('app.example.com', new Token(jwt({ exp: sec(NOW) + 10 })));
  const f = fakeFetch(() => loginRedirect());
  const a = createAccess({ hosts: ['app.example.com'], store, fetch: f, now: () => NOW });
  const err = await a.fetch('https://app.example.com/').catch((e) => e);
  assert.equal(f.calls[0].headers['cf-access-token'], undefined);
  assert.equal(err.challenge.reason, 'token_expired');
  assert.ok(store.get('app.example.com'));
  assert.equal((await a.headers('https://app.example.com/')).get('cf-access-token'), null);
  assert.ok(store.get('app.example.com'));
});

test('the retry after a sign-in sends a token inside the expiry skew', async () => {
  // cloudflared hands out its saved token until exp, so a sign-in can return
  // one with less than expirySkewMs left.
  const t = jwt({ exp: sec(NOW) + 10 });
  const f = fakeFetch((c) => (c.headers['cf-access-token'] === t ? ok('in') : loginRedirect()));
  let runs = 0;
  const a = createAccess({
    hosts: ['app.example.com'],
    fetch: f,
    now: () => NOW,
    login: async () => {
      runs++;
      return t;
    },
  });
  const res = await a.fetch('https://app.example.com/api');
  assert.equal(await res.text(), 'in');
  assert.equal(runs, 1);
  assert.equal(f.calls.length, 2);
  // The next request skips the sign-in and retries with the stored token.
  const again = await a.fetch('https://app.example.com/api');
  assert.equal(await again.text(), 'in');
  assert.equal(runs, 1);
  assert.equal(f.calls.length, 4);
  assert.equal(f.calls[2].headers['cf-access-token'], undefined);
});

test('concurrent requests share a stored token inside the expiry skew without a sign-in', async () => {
  const t = jwt({ exp: sec(NOW) + 10 });
  const store = new MemoryStore();
  store.set('app.example.com', new Token(t));
  const f = fakeFetch((c) => (c.headers['cf-access-token'] === t ? ok() : loginRedirect()));
  let runs = 0;
  const a = createAccess({
    hosts: ['app.example.com'],
    store,
    fetch: f,
    now: () => NOW,
    login: async () => {
      runs++;
      return fresh();
    },
  });
  const all = await Promise.all(Array.from({ length: 8 }, () => a.fetch('https://app.example.com/')));
  assert.ok(all.every((r) => r.status === 200));
  assert.equal(runs, 0);
});

test('the retry uses the token the sign-in returned, not the store', async () => {
  const t = fresh();
  // A store that another request keeps emptying.
  const store = { get: () => undefined, set: () => {}, delete: () => {} };
  const f = fakeFetch((c) => (c.headers['cf-access-token'] === t ? ok('in') : loginRedirect()));
  const a = createAccess({ hosts: ['app.example.com'], store, fetch: f, now: () => NOW, login: async () => t });
  const res = await a.fetch('https://app.example.com/');
  assert.equal(await res.text(), 'in');
  assert.equal(f.calls.length, 2);
});

test('a same-host redirect after a sign-in keeps a token inside the expiry skew', async () => {
  const t = jwt({ exp: sec(NOW) + 10 });
  const f = fakeFetch((c) => {
    if (c.headers['cf-access-token'] !== t) return loginRedirect();
    return c.url.endsWith('/start') ? redirect('/api') : ok('in');
  });
  const a = createAccess({ hosts: ['app.example.com'], fetch: f, now: () => NOW, login: async () => t });
  const res = await a.fetch('https://app.example.com/start');
  assert.equal(await res.text(), 'in');
  assert.equal(f.calls.length, 3);
});

test('a stored token two seconds from exp leads to a new sign-in', async () => {
  const old = jwt({ exp: sec(NOW) + 1, n: 1 });
  const t = fresh();
  const store = new MemoryStore();
  store.set('app.example.com', new Token(old));
  const f = fakeFetch((c) => (c.headers['cf-access-token'] === t ? ok('in') : loginRedirect()));
  let runs = 0;
  const a = createAccess({
    hosts: ['app.example.com'],
    store,
    fetch: f,
    now: () => NOW,
    login: async () => {
      runs++;
      return t;
    },
  });
  const res = await a.fetch('https://app.example.com/');
  assert.equal(await res.text(), 'in');
  assert.equal(runs, 1);
  assert.equal(store.get('app.example.com').jwt, t);
});

test('rejected stored token is forgotten, denied keeps it', async () => {
  const store = new MemoryStore();
  store.set('app.example.com', new Token(fresh()));
  const deny = fakeFetch(() => access403Html());
  await createAccess({ hosts: ['app.example.com'], store, fetch: deny, now: () => NOW })
    .fetch('https://app.example.com/')
    .catch(() => {});
  assert.ok(store.get('app.example.com'), 'kept on 403');
  const f = fakeFetch(() => loginRedirect());
  await createAccess({ hosts: ['app.example.com'], store, fetch: f, now: () => NOW })
    .fetch('https://app.example.com/')
    .catch(() => {});
  assert.equal(store.get('app.example.com'), undefined);
});

test('Set-Cookie capture and logout', async () => {
  const t = fresh();
  const store = new MemoryStore();
  let i = 0;
  const f = fakeFetch(() => {
    i++;
    const h = new Headers();
    if (i === 1) h.append('set-cookie', `CF_Authorization=${t}; Path=/; Secure; HttpOnly; Expires=Wed, 02 Dec 2026 12:00:00 GMT`);
    if (i === 3) h.append('set-cookie', 'CF_Authorization=; Max-Age=0; Path=/');
    h.append('set-cookie', 'other=1');
    return new Response('ok', { headers: h });
  });
  const a = createAccess({ hosts: ['app.example.com'], store, fetch: f, now: () => NOW });
  await a.fetch('https://app.example.com/');
  assert.equal(store.get('app.example.com').jwt, t);
  await a.fetch('https://app.example.com/');
  assert.equal(f.calls[1].headers['cf-access-token'], t);
  await a.fetch('https://app.example.com/');
  assert.equal(store.get('app.example.com'), undefined);

  const f2 = fakeFetch(() => new Response('ok', { headers: { 'set-cookie': `CF_Authorization=${t}` } }));
  const s2 = new MemoryStore();
  await createAccess({ hosts: ['app.example.com'], store: s2, fetch: f2, ignoreSetCookie: true, now: () => NOW }).fetch(
    'https://app.example.com/',
  );
  assert.equal(s2.get('app.example.com'), undefined);
});

test('login runs once, stores the token and replays the body', async () => {
  const t = fresh();
  const f = fakeFetch((c) => (c.headers['cf-access-token'] === t ? ok('in') : loginRedirect()));
  const seen = [];
  const a = createAccess({
    hosts: ['app.example.com'],
    fetch: f,
    now: () => NOW,
    login: async (ch) => {
      seen.push(ch.reason);
      return t;
    },
  });
  const res = await a.fetch('https://app.example.com/api', { method: 'POST', body: JSON.stringify({ a: 1 }) });
  assert.equal(await res.text(), 'in');
  assert.deepEqual(seen, ['login_required']);
  assert.equal(f.calls.length, 2);
  assert.equal(f.calls[1].body, '{"a":1}');
  assert.equal(a.store.get('app.example.com').jwt, t);
});

test('login is shared by concurrent requests', async () => {
  const t = fresh();
  const f = fakeFetch((c) => (c.headers['cf-access-token'] === t ? ok() : loginRedirect()));
  let runs = 0;
  const a = createAccess({
    hosts: ['app.example.com'],
    fetch: f,
    now: () => NOW,
    login: async () => {
      runs++;
      await new Promise((r) => setTimeout(r, 20));
      return new Token(t);
    },
  });
  const all = await Promise.all(Array.from({ length: 8 }, () => a.fetch('https://app.example.com/')));
  assert.ok(all.every((r) => r.status === 200));
  assert.equal(runs, 1);
});

test('login failure is reported with the cause', async () => {
  const f = fakeFetch(() => loginRedirect());
  const boom = new Error('user closed the browser');
  const a = createAccess({ hosts: ['app.example.com'], fetch: f, login: async () => Promise.reject(boom) });
  const err = await a.fetch('https://app.example.com/').catch((e) => e);
  assert.ok(err instanceof AccessError);
  assert.equal(err.loginError, boom);
  assert.equal(err.cause, boom);
  assert.match(err.message, /sign-in failed: user closed the browser/);
});

test('no retry for a one-shot stream body', async () => {
  const f = fakeFetch(() => loginRedirect());
  let ran = false;
  const a = createAccess({
    hosts: ['app.example.com'],
    fetch: f,
    login: async () => {
      ran = true;
      return fresh();
    },
  });
  const body = new ReadableStream({
    start(c) {
      c.enqueue(new TextEncoder().encode('once'));
      c.close();
    },
  });
  const err = await a.fetch('https://app.example.com/', { method: 'POST', body, duplex: 'half' }).catch((e) => e);
  assert.ok(err instanceof AccessError);
  assert.equal(ran, false);
  assert.equal(f.calls.length, 1);
});

test('a second challenge after sign-in is returned', async () => {
  const f = fakeFetch(() => loginRedirect());
  let runs = 0;
  const a = createAccess({
    hosts: ['app.example.com'],
    fetch: f,
    now: () => NOW,
    login: async () => {
      runs++;
      return fresh();
    },
  });
  const err = await a.fetch('https://app.example.com/').catch((e) => e);
  assert.ok(err instanceof AccessError);
  assert.equal(runs, 1);
  assert.equal(f.calls.length, 2);
});

test('waiting for a sign-in honors the abort signal', async () => {
  const f = fakeFetch(() => loginRedirect());
  let release;
  const gate = new Promise((r) => (release = r));
  const a = createAccess({
    hosts: ['app.example.com'],
    fetch: f,
    login: async () => {
      await gate;
      return fresh();
    },
  });
  const first = a.fetch('https://app.example.com/').catch((e) => e);
  await new Promise((r) => setTimeout(r, 10));
  const ctl = new AbortController();
  const second = a.fetch('https://app.example.com/', { signal: ctl.signal }).catch((e) => e);
  await new Promise((r) => setTimeout(r, 10));
  ctl.abort(new Error('gave up'));
  const err = await second;
  assert.equal(err.message, 'gave up');
  release();
  await first;
});

test('serviceTokenFor and first match wins', async () => {
  const f = fakeFetch(() => ok());
  const other = { clientId: 'other.access', clientSecret: 'othersecret' };
  const a = createAccess({
    serviceTokens: [
      { host: 'a.example.com', token: other },
      { host: '*.example.com', token: ST },
    ],
    fetch: f,
  });
  await a.fetch('https://a.example.com/');
  await a.fetch('https://b.example.com/');
  assert.equal(f.calls[0].headers['cf-access-client-id'], 'other.access');
  assert.equal(f.calls[1].headers['cf-access-client-id'], ST.clientId);

  const g = fakeFetch(() => ok());
  const b = createAccess({
    hosts: ['*.example.com'],
    serviceToken: ST,
    serviceTokenFor: (h) => (h === 'x.example.com' ? other : undefined),
    fetch: g,
  });
  await b.fetch('https://x.example.com/');
  await b.fetch('https://y.example.com/');
  assert.equal(g.calls[0].headers['cf-access-client-id'], 'other.access');
  assert.equal(g.calls[1].headers['cf-access-client-id'], undefined);

  const bad = createAccess({ hosts: ['x.example.com'], serviceTokenFor: () => ({ clientId: 'a b', clientSecret: 'c' }), fetch: g });
  await assert.rejects(bad.fetch('https://x.example.com/'), /client ID has characters/);
});

test('headers() helper', async () => {
  const t = fresh();
  const store = new MemoryStore();
  store.set('app.example.com', new Token(t));
  const a = createAccess({ hosts: ['app.example.com'], serviceToken: ST, store, now: () => NOW });
  const h = await a.headers('wss://app.example.com/socket');
  assert.equal(h.get('cf-access-client-id'), ST.clientId);
  assert.equal(h.get('cf-access-token'), t);
  const noSt = await a.headers('https://app.example.com/', { includeServiceToken: false });
  assert.equal(noSt.get('cf-access-client-secret'), null);
  assert.equal(noSt.get('cf-access-token'), t);
  assert.equal([...(await a.headers('https://other.example.com/')).keys()].length, 0);
  store.set('app.example.com', new Token(jwt({ exp: sec(NOW) - 1 })));
  assert.equal((await a.headers('https://app.example.com/')).get('cf-access-token'), null);
  assert.equal(store.get('app.example.com'), undefined);
});

test('caller request is untouched and caller service headers win', async () => {
  const f = fakeFetch(() => ok());
  const a = createAccess({ hosts: ['app.example.com'], serviceToken: ST, fetch: f });
  const req = new Request('https://app.example.com/', { headers: { 'x-a': '1' } });
  await a.fetch(req);
  assert.equal(req.headers.get('cf-access-client-id'), null);
  assert.equal(f.calls[0].headers['x-a'], '1');
  assert.equal(f.calls[0].headers['cf-access-client-id'], ST.clientId);
  const init = { headers: { 'CF-Access-Client-Id': 'mine.access', 'CF-Access-Client-Secret': 'minesecret' } };
  await a.fetch('https://app.example.com/', init);
  assert.equal(f.calls[1].headers['cf-access-client-id'], 'mine.access');
  assert.deepEqual(Object.keys(init.headers), ['CF-Access-Client-Id', 'CF-Access-Client-Secret']);
});

test('createAccess validation', () => {
  assert.throws(() => createAccess({}), /no protected hosts/);
  assert.throws(() => createAccess({ hosts: ['https://app.example.com'] }), /bare host name/);
  assert.throws(() => createAccess({ hosts: ['*.com'] }), /at least one dot/);
  assert.throws(() => createAccess({ hosts: ['a.*.example.com'] }), /only one leading/);
  assert.throws(() => createAccess({ hosts: ['bücher.example'] }), /punycode/);
  assert.throws(() => createAccess({ hosts: ['a.example.com'], serviceToken: { clientId: 'x', clientSecret: '' } }), /both/);
  assert.throws(
    () => createAccess({ serviceTokens: [{ host: 'a.example.com', token: { clientId: 'x', clientSecret: 'y z' } }] }),
    /host a\.example\.com/,
  );
  assert.throws(() => createAccess({ hosts: ['a.example.com'], expirySkewMs: -1 }), /negative/);
  assert.throws(() => createAccess({ hosts: ['a.example.com'], placement: 'query' }), /placement/);
});

test('nothing prints secrets', async () => {
  const t = fresh();
  const tok = new Token(t);
  const store = new MemoryStore();
  store.set('app.example.com', tok);
  const a = createAccess({ hosts: ['app.example.com'], serviceToken: ST, store });
  const f = fakeFetch(() => loginRedirect());
  const err = await createAccess({ hosts: ['app.example.com'], fetch: f })
    .fetch('https://app.example.com/x?token=secretquery')
    .catch((e) => e);
  assert.ok(err instanceof AccessError);
  const printed = [
    String(tok),
    JSON.stringify(tok),
    inspect(tok),
    inspect({ tok }),
    String(store),
    String(a),
    inspect(a),
    JSON.stringify(a),
    inspect(err),
    JSON.stringify(err),
    String(err),
    err.stack,
  ].join('\n');
  assert.doesNotMatch(printed, /secretquery|kid=k1/);
  assert.match(inspect(err), /reason: login_required/);
  assert.doesNotMatch(printed, new RegExp(t.split('.')[1]));
  assert.doesNotMatch(printed, /topsecret/);
  assert.match(String(tok), /me@example\.com/);
});

test('Access 401 is login required and runs login', async () => {
  const t = fresh();
  const f = fakeFetch((c) => (c.headers['cf-access-token'] === t ? ok() : access401()));
  const a = createAccess({ hosts: ['app.example.com'], fetch: f, now: () => NOW, login: async () => t });
  assert.equal((await a.fetch('https://app.example.com/')).status, 200);

  const g = fakeFetch(() => access401());
  const err = await createAccess({ hosts: ['app.example.com'], fetch: g }).fetch('https://app.example.com/').catch((e) => e);
  assert.equal(err.challenge.reason, 'login_required');
  assert.equal(err.challenge.loginUrl, undefined);
});

test('custom detector cannot move the host', async () => {
  const f = fakeFetch(() => ok());
  const a = createAccess({
    hosts: ['app.example.com'],
    fetch: f,
    detector: () => ({ host: 'evil.example.org', reason: 'denied', status: 418, loginUrl: undefined, ray: undefined }),
  });
  const err = await a.fetch('https://app.example.com/').catch((e) => e);
  assert.equal(err.challenge.host, 'app.example.com');
  assert.equal(err.challenge.status, 418);
});

test('cookie mode retry replaces a stale caller cookie', async () => {
  const t = fresh();
  const stale = jwt({ exp: sec(NOW) + 100, n: 'stale' });
  const f = fakeFetch((c) => (c.headers.cookie?.includes(t) ? ok() : loginRedirect()));
  const a = createAccess({ hosts: ['app.example.com'], placement: 'cookie', fetch: f, now: () => NOW, login: async () => t });
  const res = await a.fetch('https://app.example.com/', { headers: { cookie: `x=1; CF_Authorization=${stale}` } });
  assert.equal(res.status, 200);
  assert.equal(f.calls[1].headers.cookie, `x=1; CF_Authorization=${t}`);
});

test('a Host header naming another host gets nothing', async () => {
  const f = fakeFetch(() => ok());
  const a = createAccess({ hosts: ['app.example.com'], serviceToken: ST, fetch: f });
  await a.fetch('https://app.example.com/', { headers: { host: 'other.example.com' } });
  await a.fetch('https://app.example.com/', { headers: { host: 'APP.example.com:443' } });
  assert.equal(f.calls[0].headers['cf-access-client-id'], undefined);
  assert.equal(f.calls[1].headers['cf-access-client-id'], ST.clientId);
});

test('wrap() uses the given fetch', async () => {
  const f = fakeFetch(() => ok('wrapped'));
  const a = createAccess({ hosts: ['app.example.com'], serviceToken: ST });
  const wrapped = a.wrap(f);
  assert.equal(await (await wrapped('https://app.example.com/')).text(), 'wrapped');
  assert.equal(f.calls[0].headers['cf-access-client-id'], ST.clientId);
  const { fetch } = createAccess({ hosts: ['app.example.com'], serviceToken: ST, fetch: f });
  assert.equal((await fetch('https://app.example.com/')).status, 200, 'fetch is bound');
});

test('async store', async () => {
  const t = fresh();
  const m = new Map([['app.example.com', new Token(t)]]);
  const store = {
    get: async (h) => m.get(h),
    set: async (h, v) => void m.set(h, v),
    delete: async (h) => void m.delete(h),
  };
  const f = fakeFetch(() => ok());
  const a = createAccess({ hosts: ['App.Example.com'], store, fetch: f, now: () => NOW });
  await a.fetch('https://APP.example.com/');
  assert.equal(f.calls[0].headers['cf-access-token'], t);
  await a.signOut('APP.example.com');
  assert.equal(m.size, 0);
});

test('other caller headers that must not cross hosts', async () => {
  const f = fakeFetch((c, i) => (i === 0 ? redirect('//elsewhere.example.org/x') : ok()));
  const a = createAccess({ hosts: ['app.example.com'], serviceToken: ST, fetch: f });
  await a.fetch('https://app.example.com/', {
    headers: {
      'cf-access-foo': '1',
      'cf-access-jwt-assertion': 'x.y.z',
      'proxy-authorization': 'Basic abc',
      host: 'app.example.com',
      'x-keep': 'yes',
    },
  });
  assert.equal(f.calls[1].url, 'https://elsewhere.example.org/x');
  assert.deepEqual(f.calls[1].headers, { 'x-keep': 'yes' });
});

test('a protected host on another port is a new origin', async () => {
  const f = fakeFetch((c, i) => (i === 0 ? redirect('https://app.example.com:8443/') : ok()));
  const a = createAccess({ hosts: ['app.example.com'], serviceToken: ST, fetch: f });
  await a.fetch('https://app.example.com/', { headers: { authorization: 'Bearer mine' } });
  assert.equal(f.calls[1].headers.authorization, undefined);
  assert.equal(f.calls[1].headers['cf-access-client-id'], ST.clientId, 'added again for the listed host');
});

test('a Host header does not follow a redirect to a protected host', async () => {
  const f = fakeFetch((c, i) => (i === 0 ? redirect('https://api.example.com/') : ok()));
  const a = createAccess({ hosts: ['api.example.com'], serviceToken: ST, fetch: f });
  await a.fetch('https://front.example.net/', { headers: { host: 'front.example.net' } });
  assert.equal(f.calls[1].headers.host, undefined);
  assert.equal(f.calls[1].headers['cf-access-client-id'], ST.clientId);
});

test('no credentials after a redirect from https to http', async () => {
  for (const allowInsecureHttp of [false, true]) {
    const f = fakeFetch((c, i) => (i === 0 ? redirect('http://app.example.com/plain') : i === 1 ? redirect('https://app.example.com/back') : ok()));
    const a = createAccess({ hosts: ['app.example.com'], serviceToken: ST, fetch: f, allowInsecureHttp });
    await a.fetch('https://app.example.com/');
    assert.equal(f.calls[0].headers['cf-access-client-id'], ST.clientId);
    assert.equal(f.calls[1].headers['cf-access-client-id'], undefined, `allowInsecureHttp ${allowInsecureHttp}`);
    assert.equal(f.calls[2].headers['cf-access-client-id'], undefined);
  }
});

test('redirect with a user name in Location is refused', async () => {
  const f = fakeFetch(() => redirect('https://user:pw@app.example.com/'));
  const a = createAccess({ hosts: ['app.example.com'], fetch: f });
  await assert.rejects(a.fetch('https://app.example.com/'), /user name or password/);
});

test('method rules for 301, 302 and 303', async () => {
  const cases = [
    ['PUT', 303, 'GET'],
    ['DELETE', 303, 'GET'],
    ['HEAD', 303, 'HEAD'],
    ['DELETE', 301, 'DELETE'],
    ['PUT', 302, 'PUT'],
    ['POST', 301, 'GET'],
  ];
  for (const [method, status, want] of cases) {
    const f = fakeFetch((c, i) => (i === 0 ? redirect('/next', status) : ok()));
    const a = createAccess({ hosts: ['app.example.com'], fetch: f });
    await a.fetch('https://app.example.com/', { method });
    assert.equal(f.calls[1].method, want, `${method} ${status}`);
  }
});

test('plain bodies are sent as bytes, streams as streams', async () => {
  const f = fakeFetch(() => ok());
  const a = createAccess({ hosts: ['app.example.com'], fetch: f });
  await a.fetch('https://app.example.com/', { method: 'POST', body: 'hello' });
  assert.ok(f.calls[0].init.body instanceof Uint8Array);
  assert.equal(f.calls[0].init.duplex, undefined);
  assert.equal(f.calls[0].headers['content-type'], 'text/plain;charset=UTF-8');
  const fd = new FormData();
  fd.set('k', 'v');
  await a.fetch('https://app.example.com/', { method: 'POST', body: fd });
  assert.match(f.calls[1].headers['content-type'], /^multipart\/form-data; boundary=/);
  assert.match(f.calls[1].body, /name="k"/);
  const body = new ReadableStream({
    start(c) {
      c.enqueue(new TextEncoder().encode('s'));
      c.close();
    },
  });
  await a.fetch('https://app.example.com/', { method: 'POST', body, duplex: 'half' });
  assert.equal(f.calls[2].init.duplex, 'half');
  assert.equal(f.calls[2].body, 's');
});

test('a 307 cannot resend a stream body', async () => {
  const f = fakeFetch((c, i) => (i === 0 ? redirect('/v2', 307) : ok()));
  const a = createAccess({ hosts: ['app.example.com'], fetch: f });
  const body = new ReadableStream({
    start(c) {
      c.enqueue(new TextEncoder().encode('s'));
      c.close();
    },
  });
  await assert.rejects(a.fetch('https://app.example.com/', { method: 'PUT', body, duplex: 'half' }), TypeError);
});

test('a Request with a body is sent once and not retried', async () => {
  const f = fakeFetch(() => loginRedirect());
  let ran = false;
  const a = createAccess({
    hosts: ['app.example.com'],
    fetch: f,
    login: async () => {
      ran = true;
      return fresh();
    },
  });
  const req = new Request('https://app.example.com/', { method: 'POST', body: 'payload' });
  const err = await a.fetch(req).catch((e) => e);
  assert.ok(err instanceof AccessError);
  assert.equal(f.calls[0].body, 'payload');
  assert.equal(ran, false);
});

test('aborting the request that started a sign-in does not stop it', async () => {
  const t = fresh();
  const f = fakeFetch((c) => (c.headers['cf-access-token'] === t ? ok() : loginRedirect()));
  let runs = 0;
  let loginSignal;
  let release;
  const gate = new Promise((r) => (release = r));
  const a = createAccess({
    hosts: ['app.example.com'],
    fetch: f,
    now: () => NOW,
    login: async (ch, { signal }) => {
      runs++;
      loginSignal = signal;
      await gate;
      return t;
    },
  });
  const ctl = new AbortController();
  const first = a.fetch('https://app.example.com/', { signal: ctl.signal }).catch((e) => e);
  await new Promise((r) => setTimeout(r, 10));
  const second = a.fetch('https://app.example.com/');
  await new Promise((r) => setTimeout(r, 10));
  ctl.abort(new Error('first gave up'));
  assert.equal((await first).message, 'first gave up');
  assert.equal(loginSignal.aborted, false);
  release();
  assert.equal((await second).status, 200);
  assert.equal(runs, 1);
});

test('the sign-in signal aborts when every waiter has given up', async () => {
  const f = fakeFetch(() => loginRedirect());
  let loginSignal;
  const a = createAccess({
    hosts: ['app.example.com'],
    fetch: f,
    login: (ch, { signal }) => {
      loginSignal = signal;
      return new Promise((_, reject) => signal.addEventListener('abort', () => reject(signal.reason)));
    },
  });
  const c1 = new AbortController();
  const c2 = new AbortController();
  const p1 = a.fetch('https://app.example.com/', { signal: c1.signal }).catch((e) => e);
  const p2 = a.fetch('https://app.example.com/', { signal: c2.signal }).catch((e) => e);
  await new Promise((r) => setTimeout(r, 10));
  c1.abort(new Error('one'));
  await p1;
  assert.equal(loginSignal.aborted, false);
  c2.abort(new Error('two'));
  await p2;
  assert.equal(loginSignal.aborted, true);
});

test('a failed sign-in is shared too', async () => {
  const f = fakeFetch(() => loginRedirect());
  let runs = 0;
  const a = createAccess({
    hosts: ['app.example.com'],
    fetch: f,
    login: async () => {
      runs++;
      await new Promise((r) => setTimeout(r, 20));
      throw new Error('closed');
    },
  });
  const all = await Promise.all(Array.from({ length: 8 }, () => a.fetch('https://app.example.com/').catch((e) => e)));
  assert.ok(all.every((e) => e instanceof AccessError && e.loginError.message === 'closed'));
  assert.equal(runs, 1);
});

test('caller service headers that Access refuses are reported as rejected', async () => {
  const f = fakeFetch(() => loginRedirect());
  let ran = false;
  const a = createAccess({
    hosts: ['app.example.com'],
    fetch: f,
    login: async () => {
      ran = true;
    },
  });
  const err = await a
    .fetch('https://app.example.com/', { headers: { 'CF-Access-Client-Id': 'mine.access', 'CF-Access-Client-Secret': 's' } })
    .catch((e) => e);
  assert.equal(err.challenge.reason, 'service_token_rejected');
  assert.equal(ran, false);
});

test('Set-Cookie without getSetCookie', async () => {
  const t = fresh();
  const f = fakeFetch(() => {
    const res = new Response('ok', {
      headers: { 'set-cookie': `a=1; Expires=Wed, 02 Dec 2026 12:00:00 GMT, CF_Authorization=${t}; Path=/` },
    });
    Object.defineProperty(res.headers, 'getSetCookie', { value: undefined });
    return res;
  });
  const store = new MemoryStore();
  await createAccess({ hosts: ['app.example.com'], store, fetch: f, now: () => NOW }).fetch('https://app.example.com/');
  assert.equal(store.get('app.example.com')?.jwt, t);
});

test('runtime options are passed through', async () => {
  const f = fakeFetch(() => ok());
  const dispatcher = { dispatch() {} };
  const a = createAccess({ hosts: ['app.example.com'], fetch: f });
  await a.fetch('https://app.example.com/', { dispatcher, cf: { cacheTtl: 5 }, cache: 'no-store', credentials: 'same-origin' });
  assert.equal(f.calls[0].init.dispatcher, dispatcher);
  assert.deepEqual(f.calls[0].init.cf, { cacheTtl: 5 });
  assert.equal(f.calls[0].init.cache, 'no-store');
  assert.equal('credentials' in f.calls[0].init, false);
});

test('a detector that throws', async () => {
  let cancelled = false;
  const f = fakeFetch(() => new Response(new ReadableStream({ cancel() { cancelled = true; } })));
  const a = createAccess({
    hosts: ['app.example.com'],
    fetch: f,
    detector: () => {
      throw new Error('detector broke');
    },
  });
  await assert.rejects(a.fetch('https://app.example.com/'), /detector broke/);
  assert.equal(cancelled, true);
});

test('abort during the inner fetch', async () => {
  const ctl = new AbortController();
  let started;
  const inFetch = new Promise((r) => (started = r));
  const f = async (url, init) =>
    new Promise((_, reject) => {
      init.signal.addEventListener('abort', () => reject(init.signal.reason));
      started();
    });
  const a = createAccess({ hosts: ['app.example.com'], fetch: f });
  const p = a.fetch('https://app.example.com/', { signal: ctl.signal });
  await inFetch;
  ctl.abort(new Error('stop'));
  await assert.rejects(p, /stop/);
});

test('login retry replays Blob and URLSearchParams bodies', async () => {
  for (const body of [new Blob(['blob body']), new URLSearchParams({ q: 'v' })]) {
    const t = fresh();
    const f = fakeFetch((c) => (c.headers['cf-access-token'] === t ? ok() : loginRedirect()));
    const a = createAccess({ hosts: ['app.example.com'], fetch: f, now: () => NOW, login: async () => t });
    await a.fetch('https://app.example.com/', { method: 'POST', body });
    assert.equal(f.calls.length, 2);
    assert.ok(f.calls[0].body.length > 0);
    assert.equal(f.calls[1].body, f.calls[0].body);
    assert.equal(f.calls[1].headers['content-type'], f.calls[0].headers['content-type']);
  }
});

test('a request after every waiter aborted starts a new sign-in', async () => {
  const t = fresh();
  const f = fakeFetch((c) => (c.headers['cf-access-token'] === t ? ok() : loginRedirect()));
  let runs = 0;
  let settle;
  const a = createAccess({
    hosts: ['app.example.com'],
    fetch: f,
    now: () => NOW,
    login: (ch, { signal }) => {
      runs++;
      if (runs === 1) {
        // Settles only later, after the abort, like a slow cleanup.
        return new Promise((_, reject) => signal.addEventListener('abort', () => (settle = () => reject(signal.reason))));
      }
      return Promise.resolve(t);
    },
  });
  const c1 = new AbortController();
  const p1 = a.fetch('https://app.example.com/', { signal: c1.signal }).catch((e) => e);
  await new Promise((r) => setTimeout(r, 10));
  c1.abort(new Error('first gave up'));
  await p1;
  const res = await a.fetch('https://app.example.com/');
  assert.equal(res.status, 200);
  assert.equal(runs, 2);
  settle();
});

test('service token in a single header', async () => {
  const f = fakeFetch((c) =>
    c.url.startsWith('https://app.example.com/') ? redirect('https://files.example.net/blob') : ok('blob'),
  );
  const tok = { ...ST, headerName: 'X-Service-Auth' };
  const a = createAccess({ hosts: ['app.example.com'], serviceToken: tok, fetch: f });
  await a.fetch('https://app.example.com/download');
  const first = f.calls[0].headers;
  assert.deepEqual(JSON.parse(first['x-service-auth']), {
    'cf-access-client-id': ST.clientId,
    'cf-access-client-secret': ST.clientSecret,
  });
  assert.equal(first['cf-access-client-id'], undefined);
  assert.equal(first['cf-access-client-secret'], undefined);
  assert.equal(f.calls[1].headers['x-service-auth'], undefined);
  assert.equal(serviceTokenHeaderValue(ST), first['x-service-auth']);
  assert.match(describeServiceToken(tok), /headerName: X-Service-Auth/);
  assert.doesNotMatch(describeServiceToken(tok), /topsecret/);
  assert.equal(redactHeaders({ 'x-service-auth': first['x-service-auth'] })['x-service-auth'], 'REDACTED');

  const h = await a.headers('https://app.example.com/');
  assert.equal(h.get('x-service-auth'), first['x-service-auth']);
  assert.equal(h.get('cf-access-client-id'), null);
  assert.equal((await a.headers('https://app.example.com/', { includeServiceToken: false })).get('x-service-auth'), null);
});

test('single header: Authorization, caller header wins, rejection', async () => {
  const f = fakeFetch(() => ok());
  const a = createAccess({
    serviceTokens: [{ host: 'app.example.com', token: { ...ST, headerName: 'Authorization' } }],
    fetch: f,
  });
  await a.fetch('https://app.example.com/');
  assert.equal(JSON.parse(f.calls[0].headers['authorization'])['cf-access-client-id'], ST.clientId);
  await a.fetch('https://app.example.com/', { headers: { authorization: 'Bearer mine' } });
  assert.equal(f.calls[1].headers['authorization'], 'Bearer mine');

  const g = fakeFetch(() => loginRedirect());
  const b = createAccess({ hosts: ['app.example.com'], serviceToken: { ...ST, headerName: 'Authorization' }, fetch: g });
  const err = await b.fetch('https://app.example.com/').catch((e) => e);
  assert.equal(err.challenge.reason, 'service_token_rejected');
  assert.doesNotMatch(err.message, /topsecret/);
});

test('single header name validation', () => {
  for (const header of ['', 'bad header', 'X:Y', 'Cookie', 'cf-access-token', 'CF-Access-Client-Secret', 'Host']) {
    assert.throws(() => validateServiceToken({ ...ST, headerName: header }), /header/, header);
  }
  assert.throws(() => validateServiceToken({ ...ST, headerName: 5 }), /valid header name/);
  validateServiceToken({ ...ST, headerName: 'Authorization' });
  assert.throws(
    () => createAccess({ hosts: ['a.example.com'], serviceToken: { ...ST, headerName: 'Cookie' } }),
    /Cookie header/,
  );
  const bad = createAccess({ hosts: ['a.example.com'], serviceTokenFor: () => ({ ...ST, headerName: 'x y' }), fetch: fakeFetch(() => ok()) });
  return assert.rejects(bad.fetch('https://a.example.com/'), /valid header name/);
});

test('single header: redirects, retry, caller values and redaction', async () => {
  const value = serviceTokenHeaderValue(ST);
  // A caller-set single-header token is dropped on a cross-host redirect.
  const f = fakeFetch((c, i) => (i === 0 ? redirect('https://elsewhere.example.org/') : ok()));
  const a = createAccess({ hosts: ['app.example.com'], fetch: f });
  await a.fetch('https://app.example.com/', { headers: { 'x-service-auth': value, 'x-trace': 't' } });
  assert.equal(f.calls[0].headers['x-service-auth'], value);
  assert.equal(f.calls[1].headers['x-service-auth'], undefined);
  assert.equal(f.calls[1].headers['x-trace'], 't');

  // Same-host redirect sends it again; a second listed host gets only its own token.
  const other = { clientId: 'other.access', clientSecret: 'othersecret' };
  const g = fakeFetch((c, i) =>
    i === 0 ? redirect('/next') : i === 1 ? redirect('https://b.example.com/') : ok(),
  );
  const b = createAccess({
    serviceTokens: [
      { host: 'a.example.com', token: { ...ST, headerName: 'X-Service-Auth' } },
      { host: 'b.example.com', token: other },
    ],
    fetch: g,
  });
  await b.fetch('https://a.example.com/start');
  assert.equal(g.calls[1].headers['x-service-auth'], value);
  assert.equal(g.calls[2].headers['x-service-auth'], undefined);
  assert.equal(g.calls[2].headers['cf-access-client-id'], 'other.access');

  // A caller-set pair wins over a single-header token.
  const h = fakeFetch(() => ok());
  const c = createAccess({ hosts: ['app.example.com'], serviceToken: { ...ST, headerName: 'X-Service-Auth' }, fetch: h });
  await c.fetch('https://app.example.com/', {
    headers: { 'CF-Access-Client-Id': 'mine.access', 'CF-Access-Client-Secret': 'minesecret' },
  });
  assert.equal(h.calls[0].headers['x-service-auth'], undefined);

  // A caller-set single-header token that Access refuses is reported as rejected, not a login.
  let ran = false;
  const r = fakeFetch(() => loginRedirect());
  const d = createAccess({
    hosts: ['app.example.com'],
    serviceToken: { ...ST, headerName: 'Authorization' },
    fetch: r,
    login: async () => {
      ran = true;
    },
  });
  const err = await d.fetch('https://app.example.com/', { headers: { authorization: value } }).catch((e) => e);
  assert.equal(err.challenge.reason, 'service_token_rejected');
  assert.equal(ran, false);

  assert.equal(redactHeaders({ 'x-a': '{"CF-Access-Client-Secret":"x"}' })['x-a'], 'REDACTED');
  for (const name of ['Proxy-Authorization', 'proxy-foo', 'Sec-Fetch-Mode', 'CF-Connecting-IP', 'Origin', 'TE']) {
    assert.throws(() => validateServiceToken({ ...ST, headerName: name }), /header/, name);
  }
});

test('a refused single-header token does not start a sign-in', async () => {
  const fresh2 = jwt({ exp: sec(NOW) + 3600 });
  const f = fakeFetch((c, i) => (i === 0 ? access401() : ok()));
  const a = createAccess({
    hosts: ['app.example.com'],
    serviceTokenFor: () => ({ ...ST, headerName: 'X-Service-Auth' }),
    fetch: f,
    now: () => NOW,
    login: async () => fresh2,
  });
  const err = await a.fetch('https://app.example.com/').catch((e) => e);
  // A service token was sent, so Access refusing it does not start a sign-in.
  assert.equal(err.challenge.reason, 'service_token_rejected');
  assert.equal(f.calls.length, 1);
  assert.equal(f.calls[0].headers['x-service-auth'], serviceTokenHeaderValue(ST));
});
