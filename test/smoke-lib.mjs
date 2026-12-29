// Runtime smoke test shared by smoke.mjs (Deno, Bun) and workerd.mjs (Workers).
// Uses a fake fetch, no network.
export async function smoke({ AccessError, createAccess, MemoryStore, Token }) {
  const calls = [];
  const fake = async (url, init) => {
    const h = new Headers(init.headers);
    calls.push({ url: String(url), id: h.get('cf-access-client-id'), secret: h.get('cf-access-client-secret') });
    if (String(url).endsWith('/hop')) return new Response(null, { status: 302, headers: { location: 'https://cdn.example.net/x' } });
    if (String(url).endsWith('/login')) {
      return new Response(null, { status: 302, headers: { location: 'https://t.cloudflareaccess.com/cdn-cgi/access/login/x' } });
    }
    return new Response('ok');
  };
  const access = createAccess({
    hosts: ['app.example.com'],
    serviceToken: { clientId: 'id.access', clientSecret: 'secret' },
    fetch: fake,
  });
  const res = await access.fetch('https://app.example.com/hop', { method: 'POST', body: 'x' });
  if ((await res.text()) !== 'ok') throw new Error('bad body');
  if (res.redirected !== true) throw new Error('redirected not set');
  if (calls[0].secret !== 'secret' || calls[1].secret !== null || calls[1].id !== null) throw new Error('bad headers');
  const err = await createAccess({ hosts: ['app.example.com'], fetch: fake })
    .fetch('https://app.example.com/login')
    .catch((e) => e);
  if (!(err instanceof AccessError) || err.challenge.reason !== 'login_required') throw new Error('no AccessError');
  const b64 = (o) => btoa(JSON.stringify(o)).replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
  const t = new Token(`${b64({ alg: 'none' })}.${b64({ exp: 4102444800 })}.c2ln`);
  if (!t.expiresAt) throw new Error('no exp');
  const store = new MemoryStore();
  store.set('app.example.com', t);
  const h = await createAccess({ hosts: ['app.example.com'], store }).headers('https://app.example.com/');
  if (h.get('cf-access-token') !== t.jwt) throw new Error('no token header');
}
