# Changelog

## 0.2.2

- `cloudflared()` now always runs `cloudflared access login` first, then reads the token, like
  go-cf-access v0.2.1. 0.2.1 kept its record of handed-out tokens in memory, so a short-lived CLI
  (one request per process) still got the saved token Access had refused on every run. cloudflared's
  login checks the saved token with Access and opens the browser only if it no longer works, so this
  costs one check with Access per sign-in.
- Requests no longer fail in the last 30 seconds of a token from `cloudflared`. A token counts as
  expired `expirySkewMs` (30s by default) before its exp, but cloudflared keeps handing out the same
  token until exp, so the retry after a sign-in dropped the token it had just been given. Now a token
  inside `expirySkewMs` is still left off plain requests, but it stays in the store until two seconds
  before exp (or `expirySkewMs`, if smaller). A request in that window gets the challenge, skips the
  sign-in because the stored token is still good, and retries with it. The retry uses the token the
  sign-in returned even if another request removed it from the store meanwhile.
- `cloudflared()` waits out a token with five seconds or less left, then runs `cloudflared access
  login` again for a new one. The wait stops when the request's signal aborts.

## 0.2.1

- `cloudflared()` no longer gets stuck on a token Access has refused. It used to return the token
  `cloudflared access token` had saved whenever it wasn't expired, so after a revoked or cut-short
  session every sign-in handed back the same refused token and the browser never opened until the
  token's own expiry. A saved token is now reused once per application; if the same one comes back,
  `cloudflared access login` runs, which checks it with Access and signs in again only if needed.

## 0.2.0

- A service token can go in one header instead of two: set `headerName` on the token (for example
  `'Authorization'`) to match an Access application's `read_service_tokens_from_header`. The value
  is the JSON Access expects. A request that already has that header keeps it and gets no service
  token. `headers()` returns it too.
- On a redirect to another host, any header whose value holds a single-header service token is
  dropped, including one the caller set by hand.
- `serviceTokenHeaderValue(token)` returns that value on its own.
- `redactHeaders` masks a single-header service token under any header name, and
  `describeServiceToken` shows the header name.
- README: `res.redirected` is `true` after a followed redirect (changed in 0.1.1, the README still
  said `false`).

## 0.1.1

- A response reached through one or more redirects now has `redirected` set to `true`, like fetch.
  It was `false` because the inner fetch only saw the last hop. Clones keep it.
- `maxRedirects` is now exact after a sign-in. A request that signed in and retried could follow
  one redirect more than the limit.
- Examples: a Cloudflare Worker using a service token from Worker secrets, and a Node script that
  signs in through `cloudflared`. CI type-checks the Worker example.

## 0.1.0

First release. TypeScript counterpart of the Go package github.com/happyx94/go-cf-access v0.1.0.

- `createAccess` wraps `fetch`: service tokens only to listed hosts over HTTPS, per-host tokens,
  sign-in token reuse with expiry, and `CF_Authorization` picked up from `Set-Cookie`.
- Redirects are followed one hop at a time. Nothing this package adds, and no `Authorization`,
  `Cookie`, `Host` or `CF-Access-*` header, goes to another host.
- Access login redirects, Access 401s and Access 403 pages become an `AccessError` with a reason.
- Optional sign-in hook, shared by concurrent requests to a host, that retries the request once,
  with a `cloudflared` helper in `cf-access-fetch/cloudflared`.
- Works on Node 18.17+, Bun, Deno and Cloudflare Workers. No dependencies.
