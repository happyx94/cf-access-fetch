// Fetch a URL behind Access from Node, signing in through cloudflared the
// first time. cloudflared keeps the token, so later runs skip the browser.
//
//   node node.mjs https://grafana.example.com/api/health

import { createAccess, isAccessError } from 'cf-access-fetch';
import { cloudflared } from 'cf-access-fetch/cloudflared';

const url = process.argv[2];
if (!url) {
  console.error('usage: node node.mjs <url>');
  process.exit(2);
}

const access = createAccess({
  hosts: [new URL(url).hostname],
  login: cloudflared({ output: (line) => console.error(line) }),
});

try {
  const res = await access.fetch(url);
  console.log(res.status, await res.text());
} catch (err) {
  if (isAccessError(err)) {
    console.error(`${err.challenge.reason}: ${err.message}`);
    process.exit(1);
  }
  throw err;
}
