// A Cloudflare Worker that calls an app behind Access with a service token.
//
// Store the token as secrets, not in wrangler.toml:
//   npx wrangler secret put CF_ACCESS_CLIENT_ID
//   npx wrangler secret put CF_ACCESS_CLIENT_SECRET
//
// The app needs an Access policy with the Service Auth action for this token.

import { createAccess, isAccessError, serviceTokenFromEnv } from 'cf-access-fetch';
import type { Access } from 'cf-access-fetch';

type Env = {
  CF_ACCESS_CLIENT_ID?: string;
  CF_ACCESS_CLIENT_SECRET?: string;
};

const ORIGIN = 'https://notes.example.com';

// One Access per isolate, so requests share it.
let access: Access | undefined;

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const token = serviceTokenFromEnv(env);
    if (!token) return new Response('service token secrets are not set', { status: 500 });
    access ??= createAccess({ hosts: [new URL(ORIGIN).hostname], serviceToken: token });

    const path = new URL(request.url).pathname;
    try {
      const res = await access.fetch(ORIGIN + path, { headers: { accept: 'application/json' } });
      return new Response(res.body, { status: res.status, headers: res.headers });
    } catch (err) {
      if (isAccessError(err)) {
        // service_token_rejected usually means the policy is missing or the token was rotated.
        return Response.json({ error: err.challenge.reason }, { status: 502 });
      }
      throw err;
    }
  },
};
