// Shared helpers for the tests. No network: every test passes a fake fetch.

export function jwt(claims) {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  return `${b64({ alg: 'RS256', typ: 'JWT' })}.${b64(claims)}.c2ln`;
}

export const NOW = Date.UTC(2026, 11, 1, 12, 0, 0);
export const sec = (ms) => Math.floor(ms / 1000);

export const ST = { clientId: 'abc123.access', clientSecret: 'topsecretvalue' };

// fakeFetch(handler) returns a fetch that records each call as
// { url, method, headers (lowercase object), body (string|null) } and answers
// with handler(call, index). handler returns a Response (or a promise of one).
export function fakeFetch(handler) {
  const calls = [];
  const f = async (input, init = {}) => {
    const url = String(input);
    const headers = {};
    new Headers(init.headers).forEach((v, k) => {
      headers[k] = v;
    });
    let body = null;
    if (init.body != null) body = await new Response(init.body).text();
    if (init.redirect !== 'manual') throw new Error('wrapper must send redirect: manual, got ' + init.redirect);
    if (init.signal?.aborted) throw init.signal.reason;
    const call = { url, method: init.method ?? 'GET', headers, body, init };
    calls.push(call);
    return handler(call, calls.length - 1);
  };
  f.calls = calls;
  return f;
}

export const ok = (body = 'ok', headers = {}) => new Response(body, { status: 200, headers });

export const redirect = (location, status = 302, headers = {}) =>
  new Response(null, { status, headers: { location, ...headers } });

export const loginRedirect = (host = 'app.example.com') =>
  redirect(`https://team.cloudflareaccess.com/cdn-cgi/access/login/${host}?kid=k1&redirect_url=%2Fapi`, 302, {
    'cf-ray': 'ray1-SEA',
    server: 'cloudflare',
  });

export const access401 = () =>
  new Response('{"error":"missing token"}', {
    status: 401,
    headers: {
      'cf-ray': 'ray2-SEA',
      server: 'cloudflare',
      'www-authenticate': 'Bearer resource_metadata="https://app.example.com/.well-known/cloudflare-access-protected-resource"',
      'content-type': 'application/json',
    },
  });

export const access403Html = () =>
  new Response('<html><head><title>Forbidden | Cloudflare Access</title></head><body>no</body></html>', {
    status: 403,
    headers: { 'cf-ray': 'ray3-SEA', server: 'cloudflare', 'content-type': 'text/html; charset=utf-8' },
  });
