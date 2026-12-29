# Changelog

## Unreleased

- Examples: a Cloudflare Worker using a service token from Worker secrets, and a Node script that
  signs in through `cloudflared`. CI type-checks the Worker example. No change to the package.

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
