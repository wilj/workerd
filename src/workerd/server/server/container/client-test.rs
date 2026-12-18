// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

use super::*;

#[test]
fn uri_components() {
    assert_eq!(encode_uri_component("workerd-abc_1.2"), "workerd-abc_1.2");
    assert_eq!(encode_uri_component("a b/c?d"), "a%20b%2Fc%3Fd");
    assert_eq!(encode_uri_component("!~*'()"), "!~*'()");
    assert_eq!(
        encode_uri_component(r#"{"name":["workerd-snap-"]}"#),
        "%7B%22name%22%3A%5B%22workerd-snap-%22%5D%7D"
    );
}

#[test]
fn image_aliases() {
    let resolved = resolve_image("cloudflare/debian-trixie");
    assert!(resolved.starts_with("docker.io/library/node:24.20.0-trixie-slim@sha256:"));
    assert_eq!(image_alias(resolved), "cloudflare/debian-trixie");
    assert_eq!(resolve_image("my-image"), "my-image");
    assert_eq!(image_alias("my-image"), "my-image");
}

#[test]
fn signal_names() {
    assert_eq!(signal_name(1), "SIGHUP");
    assert_eq!(signal_name(9), "SIGKILL");
    assert_eq!(signal_name(15), "SIGTERM");
    assert_eq!(signal_name(31), "SIGSYS");
    assert_eq!(signal_name(0), "SIGKILL");
    assert_eq!(signal_name(32), "SIGKILL");
}

#[test]
fn random_uuids_are_canonical_v4() {
    let id = random_uuid();
    assert_eq!(parse_snapshot_id(&id).unwrap(), id);
    assert_eq!(&id[14..15], "4");
    assert!(matches!(&id[19..20], "8" | "9" | "a" | "b"));
    assert_ne!(random_uuid(), id);
}

#[test]
fn snapshot_ids() {
    let id = "123e4567-e89b-42d3-a456-426614174000";
    assert_eq!(parse_snapshot_id(id).unwrap(), id);
    for bad in [
        "123E4567-E89B-42D3-A456-426614174000",
        "123e4567e89b42d3a456426614174000",
        "00000000-0000-0000-0000-000000000000",
        "not-a-uuid",
        "",
    ] {
        let error = parse_snapshot_id(bad).unwrap_err();
        assert_eq!(
            error.description(),
            format!("jsg.Error: Invalid snapshot ID{bad}")
        );
    }
}

#[test]
fn absolute_paths() {
    assert_eq!(parse_absolute_path("/").unwrap(), "/");
    assert_eq!(parse_absolute_path("/app/data").unwrap(), "/app/data");
    assert_eq!(
        parse_absolute_path("/app//data/./x/../").unwrap(),
        "/app/data"
    );
    let description = |path| {
        parse_absolute_path(path)
            .unwrap_err()
            .description()
            .to_owned()
    };
    assert_eq!(
        description("app"),
        "jsg.Error: Snapshot path must be absolute, got: app"
    );
    assert_eq!(
        description("/a\0b"),
        "jsg.Error: Snapshot path must not contain null bytes"
    );
    assert_eq!(
        description("/a/../.."),
        "jsg.Error: Snapshot path contains invalid components: /a/../..; expected parts.size() \
         > 0; can't use \"..\" to break out of starting directory"
    );
    assert_eq!(
        description("//a"),
        "jsg.Error: Snapshot path contains invalid components: //a; expected \
         !path.startsWith(\"/\"); expected a relative path, got absolute; path = /a"
    );
}

#[test]
fn published_host_ports() {
    let value = serde_json::json!([{"HostIp": "0.0.0.0", "HostPort": "55000"}]);
    assert_eq!(published_host_port(&value).unwrap(), Some(55000));
    assert_eq!(published_host_port(&Value::Null).unwrap(), None);
    assert_eq!(published_host_port(&serde_json::json!([])).unwrap(), None);
    assert!(published_host_port(&serde_json::json!("x")).is_err());
    assert!(published_host_port(&serde_json::json!([{"HostIp": "0.0.0.0"}])).is_err());
}

#[test]
fn snapshot_created_at_label() {
    let labels = serde_json::json!({"dev.workerd.snapshot-created-at": "1700000000"});
    assert_eq!(snapshot_created_at(Some(&labels)), Some(1_700_000_000));
    assert_eq!(snapshot_created_at(Some(&serde_json::json!({}))), None);
    assert_eq!(
        snapshot_created_at(Some(
            &serde_json::json!({"dev.workerd.snapshot-created-at": 1})
        )),
        None
    );
    assert_eq!(snapshot_created_at(None), None);
}

#[test]
fn labels_keep_their_first_order() {
    let labels = dedupe_labels(vec![
        ("b".to_owned(), "1".to_owned()),
        ("a".to_owned(), "2".to_owned()),
        ("b".to_owned(), "3".to_owned()),
    ]);
    assert_eq!(
        labels,
        [
            ("b".to_owned(), "3".to_owned()),
            ("a".to_owned(), "2".to_owned())
        ]
    );
}

#[test]
fn bridge_ipam_is_the_ipv4_entry() {
    let network =
        |json: &str| -> api::NetworkInspectResponse { serde_json::from_str(json).unwrap() };
    let dual_stack = network(
        r#"{"IPAM": {"Config": [
          {"Subnet": "fd00:dead:beef::/48", "Gateway": "fd00:dead:beef::1"},
          {"Subnet": "172.17.0.0/16", "Gateway": "172.17.0.1"}
        ]}}"#,
    );
    let config = ipv4_ipam(dual_stack).unwrap();
    assert_eq!(config.subnet, "172.17.0.0/16");
    assert_eq!(config.gateway, "172.17.0.1");

    let ipv4_only =
        network(r#"{"IPAM": {"Config": [{"Subnet": "10.0.0.0/8", "Gateway": "10.0.0.1"}]}}"#);
    assert_eq!(ipv4_ipam(ipv4_only).unwrap().gateway, "10.0.0.1");

    let ipv6_only =
        network(r#"{"IPAM": {"Config": [{"Subnet": "fd00::/64", "Gateway": "fd00::1"}]}}"#);
    assert!(ipv4_ipam(ipv6_only).is_none());
    assert!(ipv4_ipam(network(r#"{"IPAM": {"Config": null}}"#)).is_none());
    assert!(ipv4_ipam(network("{}")).is_none());
}

// Native Docker API unit contract: drive the real create/status paths, not a
// replacement container client. The HTTP peer records only the Docker metadata
// and sidecar configuration; it never starts an application process.
#[test]
fn reattachment_restores_each_containers_original_internet_setting() {
    use tokio::io::AsyncReadExt;
    use tokio::io::AsyncWriteExt;
    use workerd_capnp::config;

    let mut runtime = kj_rs_tokio::Runtime::new().unwrap();
    let mut message = capnp::message::Builder::new_default();
    message.init_root::<config::Builder<'_>>();
    let config = crate::config::to_words(&message);
    let (process_options, factory_options) = crate::process::command_options(
        crate::process::config_settings(&config).unwrap(),
        crate::process::ServeOrTestOptions {
            perfetto_trace_path: None,
            perfetto_trace_categories: None,
            async_trace_path: None,
            async_trace_stacks: None,
            async_trace_promises: false,
            experimental: false,
            pyodide_bundle_disk_cache_dir: None,
            python_save_snapshot: false,
            python_save_baseline_snapshot: false,
            python_load_snapshot: None,
            python_snapshot_dir: None,
        },
        None,
        None,
    )
    .unwrap();
    let process = ffi::process_start(&process_options).unwrap();
    let io = ffi::loop_io_new(runtime.context()).unwrap();
    let factory = Rc::new(Factory::new(
        ffi::factory_new(&process, io.clone(), config, &factory_options).unwrap(),
    ));
    let factory = runtime.block_on(async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let labels = RefCell::new(std::collections::BTreeMap::<String, Value>::new());
        let requests = RefCell::new(Vec::new());
        let configurations = RefCell::new(Vec::new());
        let serve = async {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(stream.read_u8().await.unwrap());
                }
                let head = String::from_utf8(head).unwrap();
                let length = head.lines().find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                }).unwrap_or(0);
                let mut body = vec![0; length];
                stream.read_exact(&mut body).await.unwrap();
                let line = head.lines().next().unwrap();
                requests.borrow_mut().push(line.to_owned());
                let response = if let Some(name) = line.strip_prefix("POST /containers/create?name=") {
                    let name = name.strip_suffix(" HTTP/1.1").unwrap();
                    let created: Value = serde_json::from_slice(&body).unwrap();
                    labels.borrow_mut().insert(name.to_owned(), created["Labels"].clone());
                    (201, serde_json::json!({}))
                } else if let Some(name) = line.strip_prefix("GET /containers/") {
                    let name = name.strip_suffix("/json HTTP/1.1").unwrap();
                    (200, if name.ends_with("-proxy") {
                        serde_json::json!({"State": {"Status": "running"},
                            "Config": {"Image": "interceptor"},
                            "NetworkSettings": {"Ports": {"39001/tcp": [{"HostPort": port.to_string()}]}}})
                    } else {
                        serde_json::json!({"State": {"Status": "running"},
                            "Config": {"Image": "app", "Labels": labels.borrow().get(name).unwrap()}})
                    })
                } else if line == "GET /networks/bridge HTTP/1.1" {
                    (200, serde_json::json!({"IPAM": {"Config": [{"Subnet": "127.0.0.0/8", "Gateway": "127.0.0.1"}]}}))
                } else if line == "PUT /egress HTTP/1.1" {
                    configurations.borrow_mut().push(serde_json::from_slice::<Value>(&body).unwrap());
                    (200, serde_json::json!({"protocolVersion": SIDECAR_EGRESS_PROTOCOL_VERSION}))
                } else if line.starts_with("GET /volumes?") {
                    (200, serde_json::json!({"Volumes": []}))
                } else if line.starts_with("DELETE ") {
                    (204, serde_json::json!({}))
                } else {
                    panic!("Unexpected Docker/sidecar request: {line}");
                };
                let body = response.1.to_string();
                stream.write_all(format!("HTTP/1.1 {} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    response.0, body.len(), body).as_bytes()).await.unwrap();
                stream.shutdown().await.unwrap();
            }
        };
        let exercise = async {
            let make = |id: &str| ContainerClient::new(&factory, ClientConfig {
                docker_path: format!("127.0.0.1:{port}"), id: id.to_owned(), image: Some("app".to_owned()),
                egress_interceptor_image: "interceptor".to_owned(), session_id: Some("session".to_owned()),
                privileges: api::Privileges::default(),
            }, futures::future::ready(()).boxed_local().shared());
            let mut clients = Vec::new();
            for (id, enable_internet) in [("account-a", true), ("account-b", false)] {
                let original = make(id);
                original.create_container("app", &StartParams {
                    entrypoint: None, environment: None, enable_internet,
                    labels: vec![(INTERNET_LABEL.to_owned(), (!enable_internet).to_string())],
                    directory_snapshots: Vec::new(), source: Source::Default, pid_namespace: true,
                }, &[]).await.unwrap();
                assert_eq!(labels.borrow()[id][INTERNET_LABEL], enable_internet.to_string());
                assert_eq!(labels.borrow()[id][SESSION_LABEL], "session");
                clients.push(original);
            }
            for (id, enable_internet) in [("account-a", true), ("account-b", false)] {
                let recovered = make(id);
                assert_eq!(recovered.egress.internet.get(), None);
                let before = requests.borrow().len();
                assert!(recovered.status().await.unwrap());
                assert_eq!(recovered.egress.internet.get(), Some(enable_internet));
                assert_eq!(configurations.borrow().last().unwrap()["internet"]["enabled"], enable_internet);
                assert!(requests.borrow()[before..].iter().all(|line| !line.starts_with("POST ")));
                // Exercise the actual raw TCP pass-through decision, including refusal.
                let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let target_port = target.local_addr().unwrap().port();
                let mut tunnel = tokio::net::TcpStream::connect(("127.0.0.1", recovered.egress_port.get())).await.unwrap();
                tunnel.write_all(format!("CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes()).await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") { head.push(tunnel.read_u8().await.unwrap()); }
                assert!(String::from_utf8(head).unwrap().starts_with("HTTP/1.1 202 "));
                if enable_internet {
                    let server = async {
                        let (mut socket, _) = target.accept().await.unwrap();
                        socket.write_all(b"server-first greeting").await.unwrap();
                        socket.shutdown().await.unwrap();
                    };
                    let mut greeting = String::new();
                    let (_, read) = futures::join!(server, tunnel.read_to_string(&mut greeting));
                    read.unwrap();
                    assert_eq!(greeting, "server-first greeting");
                } else {
                    assert_eq!(tunnel.read(&mut [0]).await.unwrap(), 0);
                    assert!(target.accept().now_or_never().is_none());
                }
                // Public labels remain separate from this runtime-owned Docker setting.
                recovered.set_labels(vec![(INTERNET_LABEL.to_owned(), (!enable_internet).to_string())]).await.unwrap();
                assert_eq!(labels.borrow()[id][INTERNET_LABEL], enable_internet.to_string());
                clients.push(recovered);
            }
            assert_eq!(clients[2].egress.internet.get(), Some(true));
            assert_eq!(clients[3].egress.internet.get(), Some(false));
            for invalid in [Value::Null, serde_json::json!({(INTERNET_LABEL): "invalid"})] {
                labels.borrow_mut().insert("invalid".to_owned(), invalid);
                let recovered = make("invalid");
                let before = configurations.borrow().len();
                let error = recovered.status().await.unwrap_err();
                assert!(error.description().contains("enableInternet start setting"));
                assert_eq!(recovered.egress.internet.get(), None);
                assert_eq!(configurations.borrow().len(), before);
                clients.push(recovered);
            }
            for client in clients { client.stop_egress_listener(); }
        };
        match futures::future::select(std::pin::pin!(exercise), std::pin::pin!(serve)).await {
            Either::Left(((), _)) => {},
            Either::Right(_) => unreachable!(),
        }
        // Canceled listener tasks release their factory references on their next poll.
        factory.settle_tasks().await.unwrap();
        factory
    }).unwrap();
    // Keep the last owner out of the KJ callback that was driving its task set.
    assert_eq!(Rc::strong_count(&factory), 1);
    drop(factory);
}
