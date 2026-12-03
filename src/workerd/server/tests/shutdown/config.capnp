using Workerd = import "/workerd/workerd.capnp";

const config :Workerd.Config = (
  services = [
    (name = "main", worker = (
      compatibilityDate = "2026-09-01",
      modules = [(name = "worker.mjs", esModule = embed "worker.mjs")],
      bindings = [
        (name = "STORE", durableObjectNamespace = "Store"),
        (name = "UPSTREAM", service = "upstream"),
      ],
      durableObjectNamespaces = [(className = "Store", uniqueKey = UNIQUE_KEY)],
      durableObjectStorage = (localDisk = "storage"),
    )),
    (name = "upstream", external = (address = UPSTREAM_ADDRESS)),
    (name = "storage", disk = (path = STORAGE_PATH, writable = true)),
  ],
  sockets = [(name = "http", address = "127.0.0.1:0", http = (), service = "main")],
);
