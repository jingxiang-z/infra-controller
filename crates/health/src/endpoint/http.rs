/*
 * SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

//! Generic v1 endpoint discovery. Wire records deliberately contain neither
//! NICo protobufs nor account credentials. Session grants remain memory-only.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use mac_address::MacAddress;
use nv_redfish::bmc_http::reqwest::Client as BmcHttpClient;
use reqwest::{Client, Response};
use serde::Deserialize;
use tokio::sync::Mutex;
use url::Url;

use super::{
    BmcAddr, BmcCredentials, BmcEndpoint, BoxFuture, CredentialProvider, EndpointMetadata,
    EndpointSource, MachineData, PowerShelfData, SharedSystemUuid, SwitchData, SwitchEndpointRole,
};
use crate::HealthError;
use crate::bmc::{BmcClient, BmcInstrumentation, bmc_latency_endpoint_labels};
use crate::config::HttpEndpointSourceConfig;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(25);

fn error(message: &str) -> HealthError {
    HealthError::GenericError(format!("HTTP endpoint provider: {message}"))
}

#[derive(Deserialize)]
struct Snapshot {
    endpoints: Vec<serde_json::Value>,
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
struct EndpointRecord {
    id: String,
    mac: String,
    ip: IpAddr,
    port: u16,
    kind: EndpointKind,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    labels: BTreeMap<String, String>,
}

/// The `name` field becomes this label; a provider label with the same key is dropped.
const MACHINE_NAME_LABEL: &str = "machine_name";

impl EndpointRecord {
    /// Health labels for this endpoint. Labels health does not accept are
    /// dropped individually so the endpoint stays usable.
    fn health_labels(&self) -> BTreeMap<String, String> {
        let mut labels = BTreeMap::new();
        for (name, value) in &self.labels {
            let error = if name == MACHINE_NAME_LABEL {
                Some(format!("key {name:?} is set from the endpoint name"))
            } else {
                crate::config::endpoint_label_error(name, value)
            };
            match error {
                Some(error) => {
                    tracing::warn!(endpoint_id = %self.id, %error, "dropping HTTP endpoint label");
                }
                None => {
                    labels.insert(name.clone(), value.clone());
                }
            }
        }
        let name = self
            .name
            .as_deref()
            .filter(|name| crate::config::endpoint_label_error(MACHINE_NAME_LABEL, name).is_none());
        let limit = crate::config::MAX_ENDPOINT_LABELS - usize::from(name.is_some());
        if labels.len() > limit {
            tracing::warn!(endpoint_id = %self.id, limit, "dropping HTTP endpoint labels beyond the limit");
            labels = labels.into_iter().take(limit).collect();
        }
        if let Some(name) = name {
            labels.insert(MACHINE_NAME_LABEL.into(), name.into());
        }
        labels
    }
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum EndpointKind {
    Compute,
    Nvswitch,
    PowerShelf,
    #[serde(other)]
    Unknown,
}

impl EndpointKind {
    fn metadata(self) -> Option<EndpointMetadata> {
        match self {
            Self::Compute => Some(EndpointMetadata::Machine(MachineData {
                machine_id: None,
                machine_serial: None,
                system_uuid: SharedSystemUuid::default(),
                slot_number: None,
                tray_index: None,
                nvlink_domain_uuid: None,
                driver_version: None,
            })),
            Self::Nvswitch => Some(EndpointMetadata::Switch(SwitchData {
                id: None,
                serial: None,
                log_checkpoint_identity: None,
                slot_number: None,
                tray_index: None,
                nvlink_domain_uuid: None,
                endpoint_role: SwitchEndpointRole::Bmc,
                is_primary: false,
                nmxc_enabled: false,
                nmxt_enabled: false,
            })),
            Self::PowerShelf => Some(EndpointMetadata::PowerShelf(PowerShelfData {
                id: None,
                serial: None,
                nvlink_domain_uuid: None,
            })),
            Self::Unknown => None,
        }
    }
}

struct CachedEndpoint {
    record: EndpointRecord,
    endpoint: Arc<BmcEndpoint>,
    lease: Arc<StdMutex<Instant>>,
}

pub(crate) struct HttpEndpointSource {
    http: Client,
    origin: Url,
    bmc_http: BmcHttpClient,
    proxy: Option<Url>,
    cache_size: usize,
    concurrency: NonZeroUsize,
    instrumentation: BmcInstrumentation,
    endpoints: Mutex<HashMap<String, CachedEndpoint>>,
    endpoint_ttl: Duration,
}

impl HttpEndpointSource {
    pub(crate) async fn new(
        config: &HttpEndpointSourceConfig,
        discovery_interval: Duration,
        proxy: Option<Url>,
        cache_size: usize,
        concurrency: NonZeroUsize,
        instrumentation: BmcInstrumentation,
    ) -> Result<Self, HealthError> {
        config
            .validate()
            .map_err(|_| error("invalid transport configuration"))?;
        let http = http_builder()
            .no_proxy()
            .unix_socket(config.socket.as_path())
            .build()
            .map_err(|_| error("cannot build provider client"))?;
        let mut bmc = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .danger_accept_invalid_certs(config.bmc_insecure_tls)
            .connect_timeout(Duration::from_secs(5))
            .timeout(REQUEST_TIMEOUT);
        if let Some(path) = &config.bmc_ca {
            let ca = tokio::fs::read(path)
                .await
                .map_err(|_| error("cannot read BMC CA"))?;
            for certificate in
                reqwest::Certificate::from_pem_bundle(&ca).map_err(|_| error("invalid BMC CA"))?
            {
                bmc = bmc.add_root_certificate(certificate);
            }
        }
        Ok(Self {
            http,
            // The authority provides HTTP framing only; requests use the socket.
            origin: Url::parse("http://localhost/").expect("constant HTTP origin"),
            bmc_http: BmcHttpClient::with_client(
                bmc.build()
                    .map_err(|_| error("cannot build BMC TLS client"))?,
            ),
            proxy,
            cache_size,
            concurrency,
            instrumentation,
            endpoints: Mutex::new(HashMap::new()),
            endpoint_ttl: discovery_interval.saturating_mul(4),
        })
    }

    async fn discover(&self) -> Result<Vec<Arc<BmcEndpoint>>, HealthError> {
        // Serializes fetch and commit so a slower old request cannot overwrite a
        // newer accepted population or renew retired clients.
        let mut cached = self.endpoints.lock().await;
        let response = self
            .http
            .get(
                self.origin
                    .join("v1/endpoints")
                    .map_err(|_| error("invalid discovery URL"))?,
            )
            .send()
            .await
            .map_err(|_| error("discovery request failed"))?;
        let snapshot: Snapshot = read_json(response).await?;
        let deadline = Instant::now() + self.endpoint_ttl;
        let mut ids = HashSet::new();
        let mut macs = HashSet::new();
        let mut addresses = HashSet::new();
        let mut next = HashMap::new();
        for value in snapshot.endpoints {
            let Ok(record) = serde_json::from_value::<EndpointRecord>(value) else {
                tracing::warn!("skipping malformed HTTP endpoint record");
                continue;
            };
            let Ok(mac) = record.mac.parse::<MacAddress>() else {
                tracing::warn!("skipping HTTP endpoint with invalid BMC MAC");
                continue;
            };
            if record.id.is_empty()
                || record.id.len() > 128
                || !record
                    .id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_.:".contains(&c))
                || record.port == 0
                || record.ip.is_unspecified()
                || ids.contains(&record.id)
                || macs.contains(&mac)
                || addresses.contains(&(record.ip, record.port))
            {
                tracing::warn!("skipping invalid or duplicate HTTP endpoint record");
                continue;
            }
            ids.insert(record.id.clone());
            macs.insert(mac);
            addresses.insert((record.ip, record.port));
            let (endpoint, lease) =
                if let Some(old) = cached.get(&record.id).filter(|old| old.record == record) {
                    (old.endpoint.clone(), old.lease.clone())
                } else {
                    let lease = Arc::new(StdMutex::new(deadline));
                    let provider = Arc::new(SessionProvider {
                        http: self.http.clone(),
                        url: self
                            .origin
                            .join(&format!("v1/endpoints/{}/token", record.id))
                            .map_err(|_| error("invalid session URL"))?,
                        endpoint_lease: lease.clone(),
                        session: Mutex::new(None),
                    });
                    let addr = BmcAddr {
                        ip: record.ip,
                        port: Some(record.port),
                        mac: Some(mac),
                    };
                    let metadata = record.kind.metadata();
                    let bmc = BmcClient::new(
                        self.bmc_http.clone(),
                        addr.clone(),
                        provider,
                        self.proxy.clone(),
                        self.cache_size,
                        self.concurrency,
                        self.instrumentation
                            .for_endpoint(bmc_latency_endpoint_labels(metadata.as_ref(), None)),
                    )?;
                    (
                        Arc::new(BmcEndpoint {
                            addr,
                            metadata,
                            rack_id: None,
                            labels: record.health_labels(),
                            bmc: Arc::new(bmc),
                        }),
                        lease,
                    )
                };
            next.insert(
                record.id.clone(),
                CachedEndpoint {
                    record,
                    endpoint,
                    lease,
                },
            );
        }
        // Commit the valid records together after reading the complete response.
        for (id, old) in cached.iter() {
            if !next
                .get(id)
                .is_some_and(|new| Arc::ptr_eq(&old.endpoint, &new.endpoint))
            {
                *old.lease.lock().expect("endpoint lease poisoned") = Instant::now();
            }
        }
        for entry in next.values() {
            *entry.lease.lock().expect("endpoint lease poisoned") = deadline;
        }
        *cached = next;
        Ok(cached
            .values()
            .map(|entry| entry.endpoint.clone())
            .collect())
    }
}

impl EndpointSource for HttpEndpointSource {
    fn fetch_bmc_hosts<'a>(&'a self) -> BoxFuture<'a, Result<Vec<Arc<BmcEndpoint>>, HealthError>> {
        Box::pin(async move {
            tokio::time::timeout(REQUEST_TIMEOUT, self.discover())
                .await
                .map_err(|_| error("discovery deadline exceeded"))?
        })
    }
}

// No Debug: neither grants nor the cached provider may render tokens.
#[derive(Deserialize)]
struct SessionGrant {
    #[serde(rename = "type")]
    kind: String,
    token: String,
}

struct SessionProvider {
    http: Client,
    url: Url,
    endpoint_lease: Arc<StdMutex<Instant>>,
    session: Mutex<Option<String>>,
}

impl SessionProvider {
    async fn fetch(&self, rejected: bool) -> Result<BmcCredentials, HealthError> {
        self.validate_endpoint()?;
        let mut session = self.session.lock().await;
        let body = if rejected {
            serde_json::json!({"rejected_token": session.as_deref()})
        } else {
            serde_json::json!({})
        };
        let response = self
            .http
            .post(self.url.clone())
            .json(&body)
            .send()
            .await
            .map_err(|_| error("session request failed"))?;
        let grant: SessionGrant = read_json(response).await?;
        if grant.kind != "session"
            || grant.token.is_empty()
            || http::HeaderValue::from_str(&grant.token).is_err()
        {
            return Err(error("invalid session grant"));
        }
        self.validate_endpoint()?;
        let credentials = BmcCredentials::SessionToken {
            token: grant.token.clone(),
        };
        *session = Some(grant.token);
        Ok(credentials)
    }
}

impl CredentialProvider for SessionProvider {
    fn fetch_credentials<'a>(
        &'a self,
        _endpoint: &'a BmcAddr,
    ) -> BoxFuture<'a, Result<BmcCredentials, HealthError>> {
        Box::pin(self.fetch(false))
    }

    fn fetch_replacement_credentials<'a>(
        &'a self,
        _endpoint: &'a BmcAddr,
    ) -> BoxFuture<'a, Result<BmcCredentials, HealthError>> {
        Box::pin(self.fetch(true))
    }

    fn validate_endpoint(&self) -> Result<(), HealthError> {
        if *self.endpoint_lease.lock().expect("endpoint lease poisoned") <= Instant::now() {
            return Err(error("endpoint lease expired"));
        }
        Ok(())
    }
}

fn http_builder() -> reqwest::ClientBuilder {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(REQUEST_TIMEOUT)
}

async fn read_json<T: serde::de::DeserializeOwned>(response: Response) -> Result<T, HealthError> {
    if response.status() != reqwest::StatusCode::OK {
        return Err(error(&format!("HTTP {}", response.status().as_u16())));
    }
    response
        .json()
        .await
        .map_err(|_| error("invalid JSON response"))
}

#[cfg(test)]
mod tests;
