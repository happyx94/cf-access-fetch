// Run with: deno run test/smoke.mjs, bun test/smoke.mjs
import * as mod from '../dist/esm/index.js';
import { smoke } from './smoke-lib.mjs';

await smoke(mod);
console.log('ok');
