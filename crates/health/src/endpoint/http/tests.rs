/*
 * SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

use std::sync::atomic::{AtomicUsize, Ordering};

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};

use super::*;

const MAC: &str = "00:11:22:33:44:55";

struct Fixture {
    snapshot: StdMutex<Value>,
    requests: AtomicUsize,
    replacements: AtomicUsize,
    fail: AtomicUsize,
}

async fn fixture() -> (
    HttpEndpointSource,
    Arc<Fixture>,
    tokio::task::JoinHandle<()>,
) {
    let state = Arc::new(Fixture {
        snapshot: StdMutex::new(json!({
            "endpoints": [{"id": MAC, "mac": MAC, "ip": "192.0.2.1", "port": 443,
                "kind": "compute", "labels": {"machine_name": "node-1"}}],
        })),
        requests: AtomicUsize::new(0),
        replacements: AtomicUsize::new(0),
        fail: AtomicUsize::new(0),
    });
    let router = Router::new()
        .route(
            "/v1/endpoints",
            get(|State(state): State<Arc<Fixture>>| async move {
                if state.fail.load(Ordering::SeqCst) != 0 {
                    return Err(StatusCode::SERVICE_UNAVAILABLE);
                }
                Ok(Json(state.snapshot.lock().unwrap().clone()))
            }),
        )
        .route(
            "/v1/endpoints/{id}/token",
            post(
                |State(state): State<Arc<Fixture>>, Json(body): Json<Value>| async move {
                    state.requests.fetch_add(1, Ordering::SeqCst);
                    if state.fail.load(Ordering::SeqCst) != 0 {
                        return Err(StatusCode::BAD_GATEWAY);
                    }
                    if !body["rejected_token"].is_null() {
                        state.replacements.fetch_add(1, Ordering::SeqCst);
                    }
                    Ok(Json(json!({"type": "session", "token": "fixture-token"})))
                },
            ),
        )
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let source = HttpEndpointSource {
        http: http_builder().no_proxy().build().unwrap(),
        origin,
        bmc_http: super::super::test_support::reqwest(),
        proxy: None,
        cache_size: 10,
        concurrency: NonZeroUsize::MIN,
        instrumentation: BmcInstrumentation::new(carbide_instrument::Instrumentation::noop(), None),
        endpoints: Mutex::new(HashMap::new()),
    };
    (source, state, server)
}

#[tokio::test]
async fn discovery_reuses_clients_and_successfully_empty_snapshot_retires_them() {
    let (source, state, server) = fixture().await;
    let endpoints = source.fetch_bmc_hosts().await.unwrap();
    assert!(matches!(
        &endpoints[0].metadata,
        Some(EndpointMetadata::Machine(_))
    ));
    assert_eq!(endpoints[0].labels["machine_name"], "node-1");
    assert_eq!(
        state.requests.load(Ordering::SeqCst),
        0,
        "discovery fetches no sessions"
    );
    let again = source.fetch_bmc_hosts().await.unwrap();
    assert!(Arc::ptr_eq(&again[0], &endpoints[0]));
    let mut callers = tokio::task::JoinSet::new();
    for _ in 0..12 {
        let endpoint = endpoints[0].clone();
        callers.spawn(async move { endpoint.bmc.ensure_credentials().await });
    }
    while let Some(result) = callers.join_next().await {
        result.unwrap().unwrap();
    }
    assert_eq!(state.requests.load(Ordering::SeqCst), 1);
    let provider = endpoints[0].bmc.credential_provider();
    provider
        .fetch_replacement_credentials(&endpoints[0].addr)
        .await
        .unwrap();
    assert_eq!(state.replacements.load(Ordering::SeqCst), 1);
    state.snapshot.lock().unwrap()["endpoints"] = json!([]);
    assert!(source.fetch_bmc_hosts().await.unwrap().is_empty());
    assert!(
        endpoints[0].bmc.ensure_credentials().await.is_err(),
        "retired clients stop admitting BMC work"
    );
    server.abort();
}

#[tokio::test]
async fn bad_snapshots_preserve_previous_lease_without_extending_it() {
    let (source, state, server) = fixture().await;
    let endpoints = source.fetch_bmc_hosts().await.unwrap();
    let before = *source.endpoints.lock().await[MAC].lease.lock().unwrap();
    let valid = state.snapshot.lock().unwrap().clone();
    let cases = [
        json!({"endpoints":[valid["endpoints"][0].clone(), valid["endpoints"][0].clone()]}),
        json!({"endpoints":[{"id":"broken"}]}),
    ];
    for snapshot in cases {
        *state.snapshot.lock().unwrap() = snapshot;
        assert!(source.fetch_bmc_hosts().await.is_err());
        assert_eq!(
            *source.endpoints.lock().await[MAC].lease.lock().unwrap(),
            before
        );
    }
    state.fail.store(1, Ordering::SeqCst);
    assert!(source.fetch_bmc_hosts().await.is_err());
    *source.endpoints.lock().await[MAC].lease.lock().unwrap() = Instant::now();
    assert!(endpoints[0].bmc.ensure_credentials().await.is_err());
    assert_eq!(
        state.requests.load(Ordering::SeqCst),
        0,
        "expired endpoints cannot obtain session grants"
    );
    server.abort();
}

#[tokio::test]
async fn changed_address_or_metadata_retires_old_clients() {
    let (source, state, server) = fixture().await;
    let endpoints = source.fetch_bmc_hosts().await.unwrap();
    state.snapshot.lock().unwrap()["endpoints"][0]["labels"]["machine_name"] = json!("renamed");
    let changed = source.fetch_bmc_hosts().await.unwrap();
    assert!(!Arc::ptr_eq(&endpoints[0], &changed[0]));
    assert!(endpoints[0].bmc.ensure_credentials().await.is_err());
    assert!(changed[0].bmc.ensure_credentials().await.is_ok());
    server.abort();
}

#[test]
fn transport_configuration_requires_an_absolute_socket_path() {
    let mut config = HttpEndpointSourceConfig {
        socket: "/run/fleetint/endpoints.sock".into(),
        bmc_ca: None,
    };
    assert!(config.validate().is_ok());
    for path in ["", "relative.sock"] {
        config.socket = path.into();
        assert!(config.validate().is_err());
    }
}

/// Run with OOB_ENDPOINT_PROVIDER_BIN pointing to the collector's bmc-collector
/// executable. This proves the two real implementations agree over the shared Unix socket,
/// including device-session creation and NICo's rejected-token recovery.
#[tokio::test]
#[ignore = "requires a built OOB Collector binary via OOB_ENDPOINT_PROVIDER_BIN"]
async fn collector_interoperability_over_unix_socket() {
    use nv_redfish::core::{Bmc, EntityTypeRef, ODataETag, ODataId};
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
        KeyUsagePurpose,
    };

    let binary =
        std::env::var_os("OOB_ENDPOINT_PROVIDER_BIN").expect("set OOB_ENDPOINT_PROVIDER_BIN");
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let directory = tempfile::tempdir().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca, ca_key);
    let mut params = CertificateParams::new(vec!["127.0.0.1".into()]).unwrap();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server_key = KeyPair::generate().unwrap();
    let server_cert = params.signed_by(&server_key, &issuer).unwrap();
    for (name, content) in [
        ("ca.pem", ca_cert.pem()),
        ("server.pem", server_cert.pem()),
        ("server.key", server_key.serialize_pem()),
    ] {
        tokio::fs::write(directory.path().join(name), content)
            .await
            .unwrap();
    }
    let creates = Arc::new(AtomicUsize::new(0));
    let reject = Arc::new(AtomicUsize::new(0));
    let create_count = creates.clone();
    let rejected = reject.clone();
    let hardware = Router::new()
        .route("/redfish/v1/", get(|| async { Json(json!({"SessionService":{"@odata.id":"/redfish/v1/SessionService"}})) }))
        .route("/redfish/v1/SessionService", get(|| async { Json(json!({"SessionTimeout":180,"Sessions":{"@odata.id":"/redfish/v1/SessionService/Sessions"}})) }))
        .route("/redfish/v1/SessionService/Sessions", post(move |Json(body): Json<Value>| {
            let count = create_count.clone();
            async move {
                assert_eq!(body["UserName"], "fixture-user");
                assert_eq!(body["Password"], "fixture-password");
                let generation = count.fetch_add(1, Ordering::SeqCst) + 1;
                (StatusCode::CREATED, [("X-Auth-Token", format!("token-{generation}")), ("Location", "/redfish/v1/SessionService/Sessions/1".to_string())])
            }
        }))
        .route("/redfish/v1/SessionService/Sessions/1", get(|| async { Json(json!({"Id":"1"})) }).delete(|| async { StatusCode::NO_CONTENT }))
        .route("/redfish/v1/Systems/1", get(move |headers: axum::http::HeaderMap| {
            let rejected = rejected.clone();
            async move {
                if headers.get("X-Auth-Token").and_then(|h| h.to_str().ok()) == Some("token-1") && rejected.load(Ordering::SeqCst) != 0 {
                    return Err(StatusCode::UNAUTHORIZED);
                }
                assert!(headers.contains_key("X-Auth-Token"));
                Ok(Json(json!({"@odata.id":"/redfish/v1/Systems/1"})))
            }
        }));
    let bmc_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    bmc_listener.set_nonblocking(true).unwrap();
    let bmc_port = bmc_listener.local_addr().unwrap().port();
    let bmc_tls = axum_server::tls_rustls::RustlsConfig::from_pem(
        server_cert.pem().into_bytes(),
        server_key.serialize_pem().into_bytes(),
    )
    .await
    .unwrap();
    let bmc_handle = axum_server::Handle::new();
    let bmc = tokio::spawn(
        axum_server::from_tcp_rustls(bmc_listener, bmc_tls)
            .unwrap()
            .handle(bmc_handle.clone())
            .serve(hardware.into_make_service()),
    );
    tokio::fs::write(directory.path().join("config.toml"), format!("[credentials]\nfile = 'credentials.json'\n[[targets]]\nkind = 'compute'\nip = '127.0.0.1'\nport = {bmc_port}\nmac = '{MAC}'\ncredentials_profile = 'fixture'\n")).await.unwrap();
    tokio::fs::write(
        directory.path().join("credentials.json"),
        r#"{"profiles":{"fixture":{"username":"fixture-user","password":"fixture-password"}}}"#,
    )
    .await
    .unwrap();
    let socket = directory.path().join("endpoints.sock");
    // Hold enrollment pending: the API must serve independently of collection.
    let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut command = tokio::process::Command::new(binary);
    command
        .current_dir(directory.path())
        .kill_on_drop(true)
        .args([
            "run",
            "--config",
            "config.toml",
            "--server-mode",
            "unix",
            "--server-socket",
        ])
        .arg(&socket)
        .args([
            "--insecure-tls",
            "--backend-url",
            &format!("http://{}", backend.local_addr().unwrap()),
        ])
        .env("FLEETINT_SERVICE_KEY", "fixture-service-key")
        .env("NO_PROXY", "*")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped());
    let mut process = command.spawn().unwrap();
    let config = HttpEndpointSourceConfig {
        socket,
        bmc_ca: Some(directory.path().join("ca.pem")),
    };
    let mut health = crate::config::Config::default();
    health.endpoint_sources.carbide_api = crate::config::Configurable::Disabled;
    health.endpoint_sources.http = crate::config::Configurable::Enabled(config);
    health.cache_size = 0;
    let wiring =
        crate::build_endpoint_wiring(&health, None, carbide_instrument::Instrumentation::noop())
            .await
            .unwrap();
    let endpoints = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(status) = process.try_wait().unwrap() {
                panic!("collector exited: {status}");
            }
            if let Ok(endpoints) = wiring.source.fetch_bmc_hosts().await {
                break endpoints;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("collector should become ready");
    assert_eq!(endpoints.len(), 1);
    #[derive(Deserialize)]
    struct Entity {
        #[serde(rename = "@odata.id")]
        id: ODataId,
    }
    impl EntityTypeRef for Entity {
        fn odata_id(&self) -> &ODataId {
            &self.id
        }
        fn etag(&self) -> Option<&ODataETag> {
            None
        }
    }
    let id = ODataId::from("/redfish/v1/Systems/1".to_string());
    endpoints[0].bmc.get::<Entity>(&id).await.unwrap();
    assert_eq!(creates.load(Ordering::SeqCst), 1);
    reject.store(1, Ordering::SeqCst);
    endpoints[0].bmc.get::<Entity>(&id).await.unwrap();
    assert_eq!(
        creates.load(Ordering::SeqCst),
        2,
        "rejected token replaced and read replayed through the real provider"
    );
    process.kill().await.unwrap();
    process.wait().await.unwrap();
    bmc_handle.shutdown();
    bmc.await.unwrap().unwrap();
}
