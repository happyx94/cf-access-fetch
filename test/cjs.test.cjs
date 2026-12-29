const { test } = require('node:test');
const assert = require('node:assert/strict');
const cjs = require('cf-access-fetch');
const cjsCloudflared = require('cf-access-fetch/cloudflared');

test('require and import resolve to working builds', async () => {
  assert.equal(typeof cjs.createAccess, 'function');
  assert.equal(typeof cjsCloudflared.cloudflared, 'function');
  const a = cjs.createAccess({ hosts: ['app.example.com'] });
  assert.equal(a.applies('https://app.example.com/'), true);
  const esm = await import('cf-access-fetch');
  assert.deepEqual(Object.keys(esm).sort(), Object.keys(cjs).filter((k) => k !== 'default').sort());
  const esmCf = await import('cf-access-fetch/cloudflared');
  assert.deepEqual(Object.keys(esmCf).sort(), Object.keys(cjsCloudflared).filter((k) => k !== 'default').sort());
});
