# Event Relay Home Assistant Forwarder handoff

## Ownership and boundary

Development source of truth is the existing Event Relay checkout:

- Branch: `relay-app-test`
- Base commit for this review batch: `2632c24` (App 0.2.2). The reviewed
  Relay ingress and Forwarder work is recorded in the local commit at the tip
  of `relay-app-test`; use the branch's current HEAD as the tested source.
- Integration source: `custom_components/event_relay_forwarder/`
- Integration-only README and HACS metadata source:
  `marketplace/README.md` and `marketplace/hacs.json`
- Export tool: `scripts/export-ha-integration.py`
- Generated local review tree/archive: `outputs/ha-integration-export-review-r6/`
  and `outputs/event-relay-forwarder-review-r6.zip`
- Intended separate distribution repository:
  <https://github.com/jkrenzer/mcp-event-relay-ha-integration>

The App owns MCP, OAuth/Bearer authentication, source credentials and grants,
owner/source authorization, source-level HMAC verification, replay/dedup,
subscription storage and callback delivery. The HA integration owns HA event
subscriptions, exact event-type selection, per-event selected-field
projection, a bounded queue and signed requests to the configured Relay
source. It has no HA API token, reverse command path, approval capability, or
code execution path. Event values are untrusted data.

## Ingress contract (version 1)

The integration sends one request to the exact source endpoint:

```text
POST /webhooks/{source}
Content-Type: application/json
webhook-id: <64 lowercase hex characters>
webhook-timestamp: <Unix seconds>
webhook-signature: v1,<base64 HMAC-SHA256>
```

The signature is over the exact raw body:
`ASCII(webhook-id + "." + webhook-timestamp + ".") || raw_body`, keyed by a
fresh independent 32–64 character printable ASCII source key. Never reuse the
legacy HA WebSocket access token as the webhook signing key. The timestamp
must be within 60 seconds. Redirects are not followed. The shared key is
entered through the HA integration's secret field and separately provided to
the App as a private file reference; it is not included in Supervisor
discovery.

The signed body shape is exactly. Relay's fixed wire type is `ha.event`; the
original HA event name is preserved in `payload.event_type`:

```json
{"type":"ha.event","timestamp":"2026-12-18T12:00:00Z","payload":{"event_type":"state_changed","data":{"entity_id":"sensor.example","new_state":{"state":"on"}}}}
```

The receiver validates event allowlisting, types, key names, depth, body size
and timestamp format. Secret-named fields are redacted; the integration only
projects explicitly selected fields before encoding. The App wraps accepted
data as a version 1 producer envelope with a stable event ID, source, type,
timestamp, producer ID and projected payload, then subjects it to the normal
owner-scoped event subscription and callback path.

Expected ingress results: `202` accepted, `200` same retained event
duplicate, `400` malformed framing/schema, `401` invalid/replayed signature or
timestamp, `404` unknown source/path, `413` oversize, `415` non-JSON, `409`
conflicting duplicate identity, and `503` retryable local delivery failure.
The HA integration has a queue capped at 128; it makes at most three bounded
send attempts with 1-second then 2-second waits. If attempts fail, the item is
dropped and a warning is recorded. Queue and integration dedup state are
memory-only. Relay keeps source-event deduplication in a 128-entry persistent
window and signed request IDs through their signature-validity window in a
separate bounded persistent table (capacity 4096); when that replay table is
full, new requests fail with `503` instead of evicting still-valid receipts.
An event can be accepted again after its source-event receipt ages out, so
downstream consumers should deduplicate by the stable event ID.

### App-side activation requirements

The App's `webhook_inputs` is off by default. Configure a separate entry for
the Forwarder with a stable source `name`, an `owner` granted `relay.source.v1`
for that source, exact allowed event type `ha.event`, `secret_file` pointing
to the private App config filename, and `discover_for_ha: true`. Keep this
false for unrelated/manual producers (including `radius-canary`); they must
not be announced to HA. Keep the legacy App-side HA WebSocket input off. App
startup binds each exact configured path and advertises only opted-in sources
through secret-free Supervisor discovery. The integration confirms the App
identity, source and destination and asks the user to enter the matching key.
Manual setup accepts the exact local app hostname target or an HTTPS DNS
destination on port 443. External DNS answers remain subject to strict
address validation and pinning; there is no local-address bypass.

The App must use OAuth or scoped Bearer mode and grant
`relay.source.v1` to the configured owner/source. A separate caller using
MCP must still be authenticated and granted access to that source/event. A
successful source POST by itself does not prove a ChatGPT subscription or
wake.

## Discovery and filter ownership

The App publishes `event_relay_forwarder` discovery only after its fixed
loopback server and edge route are ready. The discovery payload is limited to
the generated App hostname, fixed port `8766`, and source name. It excludes
owner IDs, signing key, event allowlist and any credential. The integration
confirms the `event_relay` App slug, generated `*-event-relay` hostname,
exact port and bounded source ID before forming an internal HTTP URL. The
manual flow validates the same source-specific route and destination policy.

HA event rules are configured in the integration options, not the App:

```text
state_changed: entity_id,new_state.state
relay_test: value
```

Only exact event names are supported (no wildcard or regex). Up to 16 event
types, 16 fields per event and four nested field levels are accepted. Each
string is capped at 256 characters, lists/maps at 16 members, nesting at four
levels and signed producer body at 1024 bytes. That leaves space for Relay's
outer envelope, capped at 1536 bytes. Secret-looking selected
fields are rejected at config time; secret-named nested data is removed at
runtime. Missing paths are skipped. Unknown, unsupported, or oversized event
values are dropped. Event content never becomes a command.

## Current synthetic evidence

Home Assistant Core `2026.12.2` was checked using its official `linux/arm64`
container image at digest
`sha256:4003b64579a9a0a585f141ae49a4213d92fa808af47813c8ea7f40bffeba824f`.
The official Core release and package metadata identify this as the exact
ARM64 image for the installed Core version. All test containers used
`--network none`, published no ports, and used only synthetic data. The Core
test mounted source read-only and copied it to disposable tmpfs; the packaged
test image had no host mounts.

- `scripts/smoke-ha-core.py` passed: it projected a real Core `State`, fired a
  synthetic event through Core's event bus, and verified the Forwarder's
  projection omitted unselected content.
- `python check.py` passed all 138 tests in the pinned Core 2026.12.2 ARM64
  image, from a disposable writable tmpfs copy of the checkout. This includes
  the two-source signed TCP intake round trip, separate owner keys/grants,
  wrong-key rejection, scoped same-ID replay handling, signed callback
  receipt, and HA callback unsubscription behavior.
- `python ha-addon/validate-package.py` passed in the same pinned image:
  Supervisor manifest/options shape and staged artifact/source hash checks.
- Focused local suites passed: 18 App/bootstrap checks, 9 source/replay
  checks, and 20 Forwarder/export checks (one Core-only test is skipped on
  the Windows host).
- The updated `Dockerfile.relay-test` built successfully for linux/arm64 from
  its pinned base. It uses a separate ARM64 dependency lock and preserves the
  existing amd64 AuthPlane lock unchanged. The build downloads only
  hash-pinned Python wheels from PyPI; the test container itself runs with
  `--network none`. Its copied `check.py` entry point passed all 138 tests
  under Python 3.14.10 with no host mounts and a disposable writable container
  layer. Its Core-only State test is skipped there; the separate Core run
  exercised it against the installed target runtime.
- The documented synthetic Compose profile was rebuilt for the host's amd64
  architecture and passed the same 138-test entry point. It selected only the
  Relay test service; the separate tunnel profile was not selected.
- The separately pinned Core run passed all 138 tests, the Supervisor-shaped
  App package validator, and `scripts/smoke-ha-core.py`. The smoke now checks
  whole `State.attributes` map projection from Core's `ReadOnlyDict`, secret
  field removal, plus actual event-bus forwarding.
- The ARM64 test-image build exposed stale hashes in its ARM64 dependencies.
  The ARM64-specific lock now uses the SHA-256 values published for those
  exact PyPI release files. The original amd64 lock and staged AuthPlane
  fixture remain unchanged.
- The Windows host denied the loopback socket in the multi-source TCP test
  (`WinError 10013`). The same test passed in the network-disabled Core
  container; the host denial is not being reported as a successful local TCP
  test.
- A later direct Windows-host run of `python check.py` also hit `WinError
  10013` in the signed Stop, manual webhook, and multi-source webhook loopback
  tests (3 errors; 138 discovered, one Core-only test skipped). This is a host
  socket permission limitation, not a passing run. The previously recorded
  isolated Linux container run remains the evidence for those TCP tests.

The focused checks and Core smoke validate integration code against Core
2026.12.2 APIs and an event bus. They do not prove a full Core application
startup, Supervisor discovery/install, HACS install, a live HA App network,
OAuth login, ChatGPT wake or Marketplace validation. App-side Relay envelope
limits are also tested locally; the Forwarder now caps its signed body at
1024 bytes to fit the 1536-byte Relay envelope limit.

The current integration-only review archive is
`outputs/event-relay-forwarder-review-r6.zip`, SHA-256
`991005e564d41f11252d684cf63888e19c36af7e7571640ad5701f81fb2d507c`.
It contains only the allowlisted integration files, README, HACS metadata and
license. Recheck it against the source before review or transfer.

## Review fixes included in this checkpoint

- Scoped webhook receipt IDs use a `v2:` namespace, while checking the legacy
  receipt ID until its expiry. This prevents a valid legacy 64-hex message ID
  from colliding with a scoped receipt hash during upgrade.
- HA Forwarder discovery permits one explicitly opted-in `ha.event` source
  per App. It never advertises `radius-canary`; manual canary sources remain
  independent. Distinct signed webhook sources must have distinct key bytes;
  each key is resolved once after privilege drop and the exact bytes used for
  registration are checked.
- The active legacy or structured HA source shares the Relay's 16-source
  registry limit with signed webhook sources, and the App rejects overflow
  during configuration validation.
- Core 2026.12.2 returns `State.attributes` as `ReadOnlyDict`; the integration
  safely converts that exact Core type after applying the member bound, so an
  explicitly selected attributes map can be projected.
- A disabled structured HA source no longer blocks reuse of its source name by
  a webhook module. The collision remains rejected when HA listening is
  active; a configuration test covers both states.
- Forwarder event field names now use Relay-compatible characters and require
  an alphanumeric first character. Rule parsing rejects unsupported names;
  nested projected objects reject them before signing or delivery. Periods
  remain path separators in rule syntax. Hyphen-separated sensitive names such
  as `secret-value` and `authorization-header` are blocked in rules and removed
  from nested projected maps; benign `my-field` remains accepted.
- `test_multi_webhook_sources.py` imports its sender module directly, removing
  an order-dependent test import.

## Local checks and test commands

From the Event Relay checkout:

```powershell
python -m unittest discover -s tests -p 'test_ha_forwarder*.py' -v
python -m compileall -q custom_components/event_relay_forwarder event_relay ha-addon/run.py ha-addon/edge.py
python ha-addon/validate-package.py
python scripts/export-ha-integration.py --tree outputs/ha-integration-export-review-r6/ --zip outputs/event-relay-forwarder-review-r6.zip
python scripts/export-ha-integration.py --tree outputs/ha-integration-export-review-r6/ --zip outputs/event-relay-forwarder-review-r6.zip --check
```

The App package validation requires PyYAML in the intended project environment.
Do not install packages globally just to run it. `python check.py` is the full
Relay suite and should be run after App source mirrors are refreshed.

## Export and repository prerequisites

The exporter has a fixed source allowlist. It writes only the README, HACS
metadata, applicable root GPL-3.0 license, and integration Python/JSON files
into the export tree and zip. It refuses to overwrite an existing destination,
checks source/export hashes, and validates that there are no extra files. The
App, its staged dependencies, credentials, outputs, test fixtures and live HA
evidence are excluded. Review both the exported tree and `git diff` before any
transfer to the separate repo.

The separate distribution repository has a README-only `main` and an earlier
development branch. HACS custom-repository installation follows the
repository's default branch, so do not claim that a development-only update
is installable through the normal HACS UI while `main` remains README-only.
No stable release or Marketplace submission is included in this local test
batch. Before distribution, verify the remote contents; copy only the verified export; validate the single
`custom_components/event_relay_forwarder` item, root `hacs.json`, README,
manifest and license; run HACS validation; create a reviewed versioned release;
then consider catalog requirements separately. Home Assistant Marketplace
requires a public repository with root HACS metadata and README, accepts one
item type per repository, installs one integration from
`custom_components/<domain>`, and refuses repositories containing HAOS Apps.
See the [official repository structure rules](https://contributors.home-assistant.io/marketplace/reference/repository-structure/).

## Migration and rollback

Keep the current App-side `inputs` HA WebSocket source intact until the
integration and App webhook route are released and tested together. For a
controlled migration: back up the App configuration and state; configure the
App `webhook_inputs` entry and matching source grant with the legacy HA input
off. The Forwarder sends the fixed Relay event type `ha.event`; the original HA
event name remains in the projected payload. Generate a fresh independent
random signing key containing 32–64 printable ASCII characters and enter the
same value in the App's `secret` or `secret_file` and the integration's
password field. Never reuse the legacy HA WebSocket access token as the
webhook signing key: it authenticates only the legacy Relay-to-HA WebSocket
connection. Install the integration on a disposable HA instance; confirm
discovery or manually enter the exact destination; choose a narrow HA event
and selected fields; verify a signed `202`, authorized subscription visibility
and one callback; then disable the legacy App-side input before allowing
normal traffic. During rollback, remove/disable the integration first and only
restore the legacy input after checking its token and authorization. Never
leave both producers enabled during steady-state operation.

Uninstalling the integration removes its HA listeners and queue. It does not
remove App owner grants, source keys, MCP subscriptions, callback allowlists,
or Relay persistent state; clean those separately only after reviewing exact
scope and backups. Removing the App Supervisor installation also removes its
discovery records, but should not be used as an integration cleanup shortcut.

## Feedback requested from the integration maintainer

Before a release, review:

1. Is HTTP on the Supervisor-private app network appropriate for the
   source-specific endpoint, given there is no host port mapping by default?
2. Is the App slug/hostname pair (`event_relay` and the generated
   `*-event-relay`) stable across supported Supervisor versions?
3. Should event payloads include a stable Home Assistant event ID/context, or
   is the current deterministic projection hash sufficient for deduplication?
4. Is a 128-entry in-memory integration queue with three attempts acceptable,
   or should first release explicitly accept at-most-once delivery after
   process shutdown?
5. Should this Marketplace repository be wired to the private App branch for
   first testing, or wait for a reviewed App patch release?

## Open gates and next step

The current integration-only review archive is
`outputs/event-relay-forwarder-review-r6.zip`, SHA-256
`991005e564d41f11252d684cf63888e19c36af7e7571640ad5701f81fb2d507c`.
The reviewed code and migration guidance have been committed locally to
`relay-app-test`. The commit was not pushed. Next, obtain maintainer feedback
on the questions above and resolve the separate distribution repository's
README-only default-branch/HACS installation gate. HACS installation,
Supervisor installation, live HA changes, Marketplace publication and catalog
submission remain unverified and are not part of this handoff.
