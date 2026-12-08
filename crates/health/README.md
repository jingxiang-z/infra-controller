# Hardware Health Service

The `carbide-health` package builds the `forge-hw-health` binary. The deployed
component is named `nico-hardware-health`.

The quickest local test runs the service against the repository's HTTPS
Redfish simulator. The supplied configuration uses one static BMC endpoint,
enables tracing and Prometheus output, and disables NICo API discovery and all
health-report sinks. No NICo API server, database, or Kubernetes cluster is
needed for this workflow.

## HTTP endpoint provider

To discover Redfish BMCs without NICo Core, configure health with exactly one of `socket` or `url`. It reads `GET /v1/endpoints` and obtains shared Redfish tokens from `POST /v1/endpoints/{id}/token`. Enable serving in the collector with `run --server-mode unix --server-socket /run/fleetint/endpoints.sock`.

```toml
endpoint_discovery_interval = "30s"

[endpoint_sources.nico_api]
enabled = false

[endpoint_sources.http]
socket = "/run/fleetint/endpoints.sock"
bmc_ca = "/run/secrets/bmc/ca.pem" # Required for a CA not trusted by the system.
bmc_insecure_tls = false # Explicitly set true to skip BMC certificate verification.
```

The socket has mode `0660`; run both processes with the required group access. Provider requests bypass proxies and never follow redirects. BMC HTTPS certificates are verified by default. Unlike the other BMC endpoint sources, this source requires a trusted certificate: supply `bmc_ca` when the BMC CA is not in the system trust store, or explicitly set `bmc_insecure_tls = true` for self-signed devices. Configure metrics/log collectors and OTLP sinks as usual. This source covers compute, NVSwitch BMCs, power shelves and untyped Redfish BMCs; switch host/NVOS authentication and NMX-C enrichment are outside this contract.

For TCP, replace `socket` with a provider origin. A loopback URL such as `http://127.0.0.1:9412` supports plain HTTP. Other addresses require HTTPS. HTTP URLs must use literal loopback IPs; hostnames such as `localhost` require HTTPS. URLs cannot contain credentials, paths beyond `/`, query parameters or fragments.

```toml
[endpoint_sources.http]
url = "https://provider.example.com:9412"
root_ca = "/run/secrets/endpoints/server-ca.pem"
client_cert = "/run/secrets/endpoints/client.crt"
client_key = "/run/secrets/endpoints/client.key"
bmc_ca = "/run/secrets/bmc/ca.pem"
bmc_insecure_tls = false
```

`root_ca` adds trust for the provider server; omit it when the server CA is already trusted by the system. Configure `client_cert` and `client_key` together for mTLS, which the collector requires off loopback. Provider TLS fields are rejected for Unix sockets and plain HTTP. All provider TLS files are loaded at startup; restart health after rotation. These settings do not inherit NICo API or SPIFFE paths. BMC trust is separate: `bmc_ca` and `bmc_insecure_tls` never change verification of the provider server.

Discovery is a complete snapshot, including an empty population. Failed responses preserve clients without renewing their local deadline, which is four discovery intervals (20 minutes with the default five-minute interval). Invalid or duplicate records are skipped with a warning; healthy records in the same snapshot remain usable. Unrecognized kinds are treated as untyped Redfish BMCs. Removal, address, label or component-kind changes retire old clients. The provider also expires stale snapshots internally. The collector supplies the same effective labels as its rendered static NICo configuration, including shared defaults and generated name, placement and `oob` labels. Already admitted operations may finish.

Token requests send `{}` and receive `{"type":"session","token":"..."}`. A BMC `403` retries with the current shared token. After a BMC `401`, health sends `{"rejected_token":"<token it used>"}` to share one replacement. Tokens have no expiry or periodic renewal; the existing BMC authentication cooldown and write retry rules still apply. Provider requests have a 25-second total timeout and five-second connect timeout. Tokens and response bodies are excluded from provider errors.

The collector owns the [API contract](https://github.com/dsx-ai-factory/fleet-intelligence-oob-collector/blob/main/crates/endpoint-provider/openapi.yaml). For a local HTTPS fixture test using both real implementations:

```bash
OOB_ENDPOINT_PROVIDER_BIN=/absolute/path/to/bmc-collector \
  cargo test -p carbide-health --lib collector_interoperability -- --ignored
```

## Static endpoint credentials

Static endpoints require one shared JSON credentials file for both
static endpoint lists. Inline `username` and `password` fields are rejected:

```toml
[endpoint_sources]
static_credentials_file = "/run/secrets/bmc/credentials.json"

[[endpoint_sources.static_bmc_endpoints]]
ip = "192.0.2.1"
mac = "aa:bb:cc:dd:ee:ff"
credentials_profile = "bmc"

[[endpoint_sources.static_switch_host_endpoints]]
ip = "192.0.2.2"
mac = "aa:bb:cc:dd:ee:01"
credentials_profile = "switch"
switch = { serial = "switch-01" }
```

See [credentials.example.json](example/credentials.example.json) for the schema.
The optional `profiles` map contains named credential sets; `overrides` contains
partial credentials keyed by MAC, ignoring letter case. Omitted and empty maps
both contain no entries. `credentials_profile` selects a profile explicitly,
requires a configured file, and rejects unknown names; there is no default.

Fields resolve independently: **per-MAC override → selected profile**. Omitted
or `null` fields inherit; empty strings are explicit values.
Usernames are required; passwords are optional. Target MACs must be unique
across both static lists.

The file path is required when either static list is nonempty and has no
default; relative paths use the working directory. One reader is shared across
targets. Startup rejects missing or
malformed files, unknown profiles, and missing usernames, logging the file path
and, for lookup errors, the target MAC.

File events trigger reloads; 60-second polling also detects atomic replacements
and Kubernetes Secret updates. Replace complete files atomically. Missing files,
unknown fields, invalid types or MACs, and malformed JSON retain the
entire last valid snapshot. Parse errors report line/column when available and
redact values.

Consumers refresh from the cached snapshot after authentication fails. Redfish
reads retry; mutating calls are not replayed. NVUE REST fetches again on the next
collection pass. gNMI refreshes before reconnecting; established streams remain
connected. Rotation can cause rejected requests or a failed REST collection pass.

Profile/override changes need no restart. Removed overrides restore profile values;
removing a selected profile or the last username causes lookup errors. Main
configuration changes, including targets and profile selections, require restart.

## Prerequisites

- Run every command from the repository root.
- Install `cargo` and the Rust toolchain pinned by
  [`rust-toolchain.toml`](../../rust-toolchain.toml).
- Make sure TCP ports `1266` and `9009` are free.

The first `cargo run` builds its binary and dependencies, so it can take
several minutes.

## Run against `bmc-mock`

Start the mock BMC in one terminal:

```bash
cargo run -p bmc-mock
```

Wait for the mock BMC to report that it is listening on port `1266`.

In a second terminal, start hardware health with the local-test
configuration:

```bash
cargo run -p carbide-health --bin forge-hw-health -- \
  crates/health/example/config.bmc-mock.toml
```

The argument after `--` is the configuration-file path. Always pass this path
for the standalone test: running without it uses defaults that enable NICo API
discovery and health-report sinks.

To include debug logs from the hardware-health crate, set `RUST_LOG` when
starting it:

```bash
RUST_LOG=carbide_health=debug \
  cargo run -p carbide-health --bin forge-hw-health -- \
  crates/health/example/config.bmc-mock.toml
```

## Verify collection

Use a third terminal to query the listener on port 9009:

```bash
curl --fail --silent --show-error http://127.0.0.1:9009/livez
curl --fail --silent --show-error http://127.0.0.1:9009/metrics \
  | rg '^carbide_'
curl --fail --silent --show-error http://127.0.0.1:9009/telemetry \
  | rg '^carbide_hardware_health_'
```

The expected results are:

- `/livez` returns `ok`. This proves that the HTTP listener is running; it
  does not prove that a BMC collection succeeded.
- `/metrics` contains service-level discovery, collector, and process metrics.
- `/telemetry` contains per-sensor gauges after the first discovery and sensor
  collection pass. The default sensor poll interval is 60 seconds.

Set `component_health_state = true` under `[sinks.prometheus]` and restart
Hardware Health to export these gauges on `/metrics`. The setting defaults to
`false` and requires an enabled Prometheus sink.

- `carbide_hardware_health_component_health_state` reports severity as `1`
  healthy, `2` warning, `3` degraded, or `4` critical.
- `carbide_hardware_health_component_health_observed_time_seconds` reports
  the selected report's observation time in Unix seconds.

Both gauges have `rack_id`, `component_type`, `component_uid`, and `report_source`
labels. The component UID uses a valid NICo ID or falls back to a hardware
serial. A static switch needs a valid `switch.id` or a hardware serial in
`switch.serial` to export either gauge. Legacy serial labels derived from an
endpoint MAC or a malformed switch ID are ineligible as component UIDs.

Reports need a rack ID, stable component identity, and observation time. The
gauges disappear when the last collector owning that component and source stops.
Prometheus recording rules can use the timestamp to decide when a report is
stale.

The tracing sink is also enabled, so the hardware-health terminal shows
endpoint discovery, collector events, and any collection errors.

## gNMI event metrics

The Prometheus sink excludes individual gNMI event records from `/telemetry`
because event IDs and creation times create distinct series for each occurrence.
The exclusion covers the built-in
`carbide_hardware_health_nvue_gnmi_events_on_change_row_severity` family and custom
metric mappings under `/system-events/system-event`, regardless of subscription
mode, metric name, unit, or metric prefix. Cached republication applies the same
exclusion. Aggregate counts and hardware state metrics remain eligible.

When `collectors.nvue.gnmi.system_events_enabled` is enabled (the default), the
built-in collector exposes `carbide_hardware_health_nvue_gnmi_events_total` on
`/metrics` for aggregate row counts by severity and logs individual event details.
Custom subscriptions alone do not produce the built-in counter or detailed event
logs. A configured OTLP sink receives built-in event metrics and custom metric
projections. OTLP export, collector caching, and reconciliation behavior are
unchanged.

## Inject an unhealthy sensor

`bmc-mock` supports runtime response injection. The following rule changes the
first temperature sensor in the default mock profile to a critical reading:

```bash
curl --fail --insecure --silent --show-error \
  --request POST \
  --header 'content-type: application/json' \
  --data '{
    "id": "hot-temperature",
    "selector": {
      "OdataId": "/redfish/v1/Chassis/Chassis_0/Sensors/Temperature_1"
    },
    "action": {
      "JsonMerge": {
        "Reading": 100,
        "Status": {"Health": "Critical"}
      }
    }
  }' \
  https://127.0.0.1:1266/injection/rules
```

After the next sensor poll, inspect the affected telemetry and the
hardware-health logs:

```bash
curl --fail --silent --show-error http://127.0.0.1:9009/telemetry \
  | rg 'sensor_name="Temperature 1"'
```

Remove all injection rules to restore normal mock readings:

```bash
curl --fail --insecure --silent --show-error \
  --request DELETE \
  https://127.0.0.1:1266/injection/rules
```

For a faster fault-injection loop, copy
[`config.bmc-mock.toml`](example/config.bmc-mock.toml), add this section, and
run hardware health with the copied file:

```toml
bmc_request_concurrency = 4

[collectors.sensors]
sensor_fetch_interval = "5s"
include_sensor_thresholds = true
```

## Stop the test

Press Ctrl-C in the hardware-health terminal and then in the `bmc-mock`
terminal. Mock injection rules are held in memory and are discarded when
`bmc-mock` exits.

For the complete configuration surface, including real BMC endpoints,
additional collectors, OTLP, and NICo API sinks, see
[`config.example.toml`](example/config.example.toml).
