// Worker module for test/workerd.capnp. Run with: npx workerd test test/workerd.capnp
import * as mod from './index.js';
import { smoke } from './smoke-lib.mjs';

export default {
  async test() {
    await smoke(mod);
  },
};
