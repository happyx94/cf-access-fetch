using Workerd = import "/workerd/workerd.capnp";

const config :Workerd.Config = (
  services = [ (name = "main", worker = .smoke) ],
);

const smoke :Workerd.Worker = (
  modules = [
    (name = "worker", esModule = embed "workerd.mjs"),
    (name = "smoke-lib.mjs", esModule = embed "smoke-lib.mjs"),
    (name = "index.js", esModule = embed "../dist/esm/index.js"),
    (name = "access.js", esModule = embed "../dist/esm/access.js"),
    (name = "challenge.js", esModule = embed "../dist/esm/challenge.js"),
    (name = "hosts.js", esModule = embed "../dist/esm/hosts.js"),
    (name = "redact.js", esModule = embed "../dist/esm/redact.js"),
    (name = "store.js", esModule = embed "../dist/esm/store.js"),
    (name = "token.js", esModule = embed "../dist/esm/token.js"),
  ],
  compatibilityDate = "2025-01-01",
);
