# cf-access-fetch

`fetch` for apps behind [Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/access-controls/).

Call an app behind Access with plain `fetch` and you get a 302 to a login page, then an HTML page where you expected JSON. Adding the `CF-Access-Client-Id` and `CF-Access-Client-Secret` headers by hand works until a redirect sends them to another host: `fetch` drops a few standard headers like `Authorization` on a cross-origin redirect, but keeps custom ones. This package wraps `fetch` so that:

- service tokens go only to the hosts you list, over HTTPS
- nothing it adds follows a redirect to another host
- a sign-in token (`cf-access-token` header or `CF_Authorization` cookie) is reused and dropped when it expires
- an Access challenge comes back as an error you can check, instead of a login page
- a sign-in can run once (for example through `cloudflared`) and the request is retried

No dependencies. Works on Node 18.17+, Bun, Deno and Cloudflare Workers (not in browsers). ESM and CommonJS, with types. It is the TypeScript counterpart of [go-cf-access](https://github.com/happyx94/go-cf-access) and [okhttp-cf-access](https://github.com/happyx94/okhttp-cf-access). Not affiliated with Cloudflare.

## Install

```
npm install cf-access-fetch
```

## Service token

```ts
import { createAccess, isAccessError, serviceTokenFromEnv } from 'cf-access-fetch';

const access = createAccess({
  hosts: ['notes.example.com', '*.lab.example.com'],
  serviceToken: serviceTokenFromEnv(), // CF_ACCESS_CLIENT_ID, CF_ACCESS_CLIENT_SECRET
});

try {
  const res = await access.fetch('https://notes.example.com/api/notes');
  console.log(await res.json());
} catch (err) {
  if (isAccessError(err) && err.challenge.reason === 'service_token_rejected') {
    // Access refused the token. Check that the app has a Service Auth policy for it.
  }
  throw err;
}
```

`access.fetch` has the same shape as `fetch`, so you can pass it to any client that takes a custom fetch. Hosts not in the list are fetched as usual, with nothing added.

Different hosts can get different tokens with `serviceTokens: [{ host, token }]` (first match wins), or you can look them up per host with `serviceTokenFor(host)`. On Workers, pass the token from `env` instead of `serviceTokenFromEnv()`.

### One header instead of two

An Access application can be set to read the service token from a single header (`read_service_tokens_from_header`, set through the API or the `cf` CLI, for example to `Authorization`). Give the token the same header name:

```ts
const access = createAccess({
  hosts: ['notes.example.com'],
  serviceToken: { clientId, clientSecret, headerName: 'Authorization' },
});
```

Requests then carry `Authorization: {"cf-access-client-id":"...","cf-access-client-secret":"..."}` instead of the two `CF-Access-Client-*` headers. If a request already has that header, it is left alone and no service token is sent. On a redirect to another host, any header holding such a value is dropped, even one you set yourself. Names that fetch won't send or that Cloudflare sets itself (`proxy-*`, `sec-*`, `cf-*`, `Cookie`, `Host` and a few others) are refused. `serviceTokenHeaderValue(token)` returns the value on its own, for a tool that asks for one header name and value. `redactHeaders` masks that value under any header name.

## Other clients

Anything that takes a custom `fetch` works. To wrap a fetch you already have, such as one with a proxy agent or retries, use `access.wrap(yourFetch)`, or pass it as the `fetch` option.

```ts
import { createClient } from '@example/api-client';

const client = createClient({ baseUrl: 'https://api.example.com', fetch: access.fetch });
```

For a client that only takes plain headers, such as a WebSocket, use `await access.headers(url)`. Once you hand these headers out, keeping them away from other hosts is up to that client.

## User sign-in with cloudflared

If `cloudflared` is installed, it can handle the browser sign-in and keep the token between runs (Node, Bun and Deno only; Deno needs `--allow-run`):

```ts
import { createAccess } from 'cf-access-fetch';
import { cloudflared } from 'cf-access-fetch/cloudflared';

const access = createAccess({
  hosts: ['grafana.example.com'],
  login: cloudflared({ output: (line) => console.error(line) }),
});
```

The first request that hits a login redirect (or an Access 401) runs `cloudflared access login`, then `cloudflared access token`, and retries once. cloudflared checks its saved token with Access first: if Access still accepts it, no browser opens; if Access refused it (revoked, or the session was cut short), cloudflared starts a browser sign-in. That holds for a new process too, so a short-lived CLI never gets a refused token back. If cloudflared's token has five seconds or less left, the sign-in waits for it to expire and runs `cloudflared access login` again for a new one. Requests to the same host that hit the challenge while a sign-in runs wait for it and share its result, even if it fails. A request's `signal` stops that request from waiting; the sign-in itself is stopped only when every waiting request has been aborted. Sign-ins are shared within one `Access`, so create one and reuse it.

Plain bodies (string, bytes, `Blob`, `FormData`, `URLSearchParams`) are read once and sent again on the retry and on a 307 or 308. A `ReadableStream` body, or the body of a `Request` you pass in, can only be sent once: such a request is not retried after a sign-in (you get the `AccessError`), and a 307 or 308 rejects with a `TypeError`.

Any other `login` function works too: return the token (a string or `Token`) and it gets stored. If it throws, its message is copied into the `AccessError` message as is, so keep secrets out of it.

Don't send a service token and run a sign-in for the same host. A service token that Access turns down is reported as `service_token_rejected`, and no sign-in runs.

## Errors

A challenge comes back as a rejected promise with an `AccessError`:

```ts
import { AccessError } from 'cf-access-fetch';

try {
  await access.fetch(url);
} catch (err) {
  if (err instanceof AccessError) {
    console.log(err.challenge.reason); // login_required, token_expired, service_token_rejected, denied
    console.log(err.loginRequired); // true for the cases a sign-in can fix
    console.log(err.challenge.loginUrl?.href); // opens the sign-in in a browser
  }
}
```

`err.code` is `CF_ACCESS_LOGIN_REQUIRED` or `CF_ACCESS_DENIED`. If a sign-in ran and failed, its error is in `err.cause`. The message names only the host, and `console.log(err)` and `JSON.stringify(err)` show the URLs with query values masked.

A 401 or 403 is treated as an Access challenge only when it came from Cloudflare's edge and looks like Access wrote it. Your own server's 403 passes through with its body intact. You can pass your own `detector`.

## Storing tokens

Sign-in tokens live in a `MemoryStore` by default. Pass `store` with `get`, `set` and `delete` (sync or async) to keep them somewhere else, like a file or KV. A `CF_Authorization` cookie the app sets is picked up too, unless you set `ignoreSetCookie`. `placement: 'cookie'` sends the token as a cookie instead of the `cf-access-token` header. `access.signOut(host)` forgets it.

## Redirects

Redirects are followed inside the wrapper, one hop at a time, so credentials are added only on hops to listed hosts. The result looks like `fetch`: `res.redirected` is `true` when a redirect was followed. One small difference: `res.url` is the last URL requested. `redirect: 'manual'` and `redirect: 'error'` behave as usual, except that an Access login redirect from a listed host still rejects with `AccessError` instead of returning the 302. A redirect from `https` to `http` is followed but gets no credentials, even with `allowInsecureHttp`.

Runtime options you pass, like undici's `dispatcher` or the Workers `cf` object, are passed on to the fetch underneath.

## Safety notes

- Don't list a wildcard on a domain other people can host on, like `*.pages.dev` or `*.github.io`. Every site there would get your credentials.
- If you set a `Host` header to a different name than the URL's host, that request gets no credentials.
- On a redirect to a different host, everything this package adds is dropped, along with `Authorization`, `Proxy-Authorization`, `Cookie`, `Host` and any `CF-Access-*` headers you set yourself.
- Plain `http://` gets nothing unless you set `allowInsecureHttp`.
- `Token`, `MemoryStore`, `Access` and `AccessError` all print with secrets masked. `redactHeaders` and `redactUrl` are there for your own logging.
- Token claims are read without checking the signature. They are only used to know when to stop sending a token. Servers should verify the `Cf-Access-Jwt-Assertion` header properly instead.

## Examples

- [`examples/worker.ts`](examples/worker.ts): a Cloudflare Worker that calls an app behind Access with a service token kept in Worker secrets.
- [`examples/node.mjs`](examples/node.mjs): a Node script that signs in through `cloudflared` the first time.

CI type-checks the Worker example against the built package.

## Other languages

- Go (`net/http`): [go-cf-access](https://github.com/happyx94/go-cf-access)
- Kotlin, JVM and Android (OkHttp): [okhttp-cf-access](https://github.com/happyx94/okhttp-cf-access)

## License

Apache-2.0
