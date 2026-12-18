# Relay synthetic MCP profile

## Home Assistant event-forwarder integration checkpoint

The new custom integration and the existing Relay HA event input remain two
supported development paths. Event-type selection and per-event field
projection belong to the integration; Relay still enforces source credentials,
owner/event grants, bounds, replay handling and subscriber delivery. Keep the
legacy input available until a migration is tested.

Local verification on Python 3.15.0b3 passed 16 focused forwarder/export
tests and 116 tests through `python check.py`. The synthetic forwarder test
projects one allowlisted HA-shaped event through the signed source route to a
mock subscriber once, verifies selected payload fields, suppresses a duplicate,
then confirms a later event produces no wake after unsubscribe. The test uses
an in-memory HTTP handler and injected callback; it does not verify HA Core,
Supervisor discovery on an installed App, a real socket, or live callbacks.
The separate signed `session.finished` fixture checks exact source/session
binding, minimal completion data, replay/conflict behavior and a single mock
receipt. Treat `agentStop`-style hooks as turn termination only, never proof of
success; no hosted ChatGPT session-finished callback is assumed.

See [the durable integration handoff](docs/ha-integration-handoff.md) for the
ingress contract, release/export boundary, exact commands, migration and
rollback. The current allowlisted review ZIP is
`outputs/event-relay-forwarder-review.zip` (SHA-256
`032321e1b0aa832827aa7fb377152a2dc8b1780be5ab959f5cd64bf1de187de5`). It is
local only and has not been installed, committed, pushed, or published. The
App package validator remains blocked: PyYAML is absent from both this host
Python and the existing project devcontainer Python environment. No parser
dependency was installed or downloaded.

## Codex Stop webhook canary preparation

The current local App manifest is being prepared as patch candidate **0.2.2**
from the 0.2.1 baseline. It is an uncommitted source candidate, not an
installable repository release; package validation and an ARM64 candidate
build remain pending. The installed 0.2.1 App lacks the inbound route.

The current dedicated Relay MCP status tool returned `Event Relay is ready.`
It exposes only read-only status in this session; it does not verify the live
source route or provide events/subscribe. Radius must separately confirm a
source-filtered subscription before any producer call. Secure MCP Tunnel
carries OpenAI-product MCP requests to the private server; it is not a
general producer-to-Relay webhook route ([official tunnel guide](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels)).
A separate approved private network route from the Langmuir Codex runtime to
the exact Relay webhook endpoint is still missing; do not substitute a public
host route or tunnel-configuration guess.

The project-local sender is `tools/codex_stop_canary.py`. It is not
registered in any `.codex/hooks.json` or active Codex configuration and sends
nothing unless `RELAY_CODEX_STOP_CANARY_ENABLED=1`. At invocation, it accepts
only a Codex `Stop` input with bounded `session_id` and `turn_id`, ignores
transcript path, working directory, model, and assistant text, and sends a
fixed `coding.agent.turn_stopped` source event with marker
`relay-stop-canary-v1` and `outcome: unknown`. The Codex Stop event means the
turn ended; it does not establish success. Official Codex docs distinguish
turn `Stop` from main-thread `SessionEnd` and list the available Stop fields:
[Codex hooks](https://learn.chatgpt.com/docs/hooks#stop).

When a separate private producer route is approved and configured, Relay
should have one source entry equivalent to the following (place the signing
key in an owner-protected file, not inline):

```yaml
webhook_inputs:
  - name: radius-canary
    owner: <dedicated-owner>
    events:
      - coding.agent.turn_stopped
    secret_file: codex-stop-canary
```

The dedicated identity needs only `relay.source.v1` for source
`radius-canary`. Radius should subscribe to MCP event `relay.source.v1` with
`arguments.source` equal to `radius-canary`, a finite TTL, and the agreed
marker `relay-stop-canary-v1`. The callback destination and signing secret
must be approved and provisioned independently; the webhook source key is
not the MCP Bearer/OAuth credential or the callback signing secret.

For an OAuth App configuration, add exactly one `webhook_inputs` source named
`radius-canary`, allow only `coding.agent.turn_stopped`, and grant the same
existing OAuth owner `relay.source.v1` for that source. Keep its independent
source key in a private file under `/config`; do not put the key in this
runbook. App options reject multiple webhook registrations in this candidate.
Keep the HA event input and the host mapping for port 8766 off unless they are
separately needed and reviewed.

The original synthetic verification uses in-memory handlers and a temporary
synthetic source-key file. It never uses the live MCP tool, DNS, a real socket,
a tunnel, or a Codex hook registration:

```powershell
python -m unittest tests.test_codex_stop_canary -v
docker compose -p event-relay-stop-fixture -f compose.relay-canary.yaml -f compose.relay-stop-fixture.yaml --profile stop-hook-fixture config --quiet
docker compose -p event-relay-stop-fixture -f compose.relay-canary.yaml -f compose.relay-stop-fixture.yaml --profile stop-hook-fixture run --rm --build codex-stop-fixture
```

The receiver test checks one matching event, exact minimal identifiers and
marker, duplicate suppression, signed delivery, unsubscribe, and silence
after unsubscribe. The test-only sender is injected; the container uses
`network_mode: none`. Compose configuration validation passed, and the Linux
container run passed 4/4 tests with exit code 0. Cleanup verification found no
remaining fixture container; its locally built test image remains cached for
reruns. The live webhook route, a ChatGPT wake, and actual Codex hook runtime
compatibility are not proven by this fixture.

An additional loopback-only test exercises the current Relay HTTP runtime and
the synthetic OAuth subscription path over an actual `127.0.0.1` socket:

```powershell
python -m unittest discover -s tests -p test_codex_stop_webhook_tcp.py -v
```

It passed 1/1 on Python 3.15.0b3. The test verifies OAuth denial/acceptance,
authenticated event discovery and subscription, the signed callback challenge,
source-signature rejection, one minimal Codex Stop wake, duplicate suppression,
conflicting replay rejection, and unsubscribe silence. The DNS result and
callback sender are injected test doubles, and the producer uses an injected
loopback sender; no external DNS, callback, ChatGPT connection, live Codex
hook, or installed Home Assistant App was used. This confirms the local
runtime path only; the installed App 0.2.1 still lacks the inbound route and
the private Langmuir-to-Relay producer path remains unverified.

The one-shot manual sender was added as a separate testable utility. Run its
local payload/signing checks with:

```powershell
python -m unittest discover -s tests -p test_manual_session_canary.py -v
```

The utility tests previously passed 3/3, and App option tests passed 14/14, including
acceptance of one scoped `radius-canary` registration and rejection of two.
The 26-module App source mirror check passed, and `python check.py` passed
121/121 on Python 3.15.0b3. The cached ARM64 App image is version 0.2.0 and
does not validate this 0.2.2 source candidate. No candidate ARM64 build was
run; the pinned ARM64 artifacts are absent from this checkout.

The manual one-shot tool `tools/manual_session_canary.py` is the primary
producer test; it does not install or activate a Codex hook. It requires the
exact `/webhooks/radius-canary` URL in `RELAY_CANARY_WEBHOOK_URL`, an
interactive `SEND` confirmation, and hidden entry of the shared source key.
Public-only HTTPS validation remains the default. An explicit
`RELAY_CANARY_ALLOW_PRIVATE_TARGET=1` opt-in applies only to this manual helper
and requires one exact lowercase hostname plus one to four exact RFC1918/ULA
addresses. Every DNS answer must match that allowlist; the chosen IP is pinned
while normal TLS certificate/hostname verification, bounded I/O, signatures
and redirect refusal remain enabled. This does not change the HA integration
sender, App MCP callback rules, or their default private-address rejection.
The helper has not sent a live event.

The App edge listens on port 8766 only inside its container network when a
webhook source is configured; the Supervisor host mapping stays null by
default. Langmuir cannot route to a Supervisor-only hostname. A separate HTTPS
reverse-proxy route would need owner approval and a verified LAN-only access
rule. Either use a trusted HTTPS route with the default public-unicast check,
or explicitly configure the manual-only private target switch, exact host and
exact address allowlist after approving the LAN route. The proxy/firewall must
still deny unapproved networks. No NGINX, firewall, DNS, Supervisor port, or
tunnel setting has been changed. The existing test tunnel carries MCP
requests toward Radius; it does not provide producer-to-App webhook ingress.

### Follow-up local verification (2026-12-18)

The focused `test_codex_stop_webhook_tcp.py` passed on the host after using the
normal scoped permission path for its `127.0.0.1` socket. The new
`test_manual_webhook_tcp.py` also passed on the host and tests the actual
manual sender, rather than a Stop hook: authenticated event discovery and
subscribe, signed verification, one signed manual event over loopback,
duplicate suppression, unsubscribe, and silence afterward. Both focused
tests passed inside the cached `event-relay-ha-local:0.2.0-arm64-smoke` image
with `--platform linux/arm64` and `--network none`. A full checkout-source
regression run in that same isolated Python 3.14.11 ARM64 runtime passed
**127/127** after the canary-private-target tests were added. For this
run, the checkout was mounted read-only and copied into container-only `/tmp`
so export tests could write there; `outputs/`, `tmp/`, `.git/`, `.venv/`,
`.serena/`, and staged binaries were excluded. The container was removed
automatically. This verifies the current source tests under an ARM64 Python
runtime; the cached image itself is still App 0.2.0 and is not a build or
startup verification of the uncommitted 0.2.2 App candidate.

The repeat host `python check.py` run was not clean: Windows aborted one later
loopback response with `WinError 10053`. The corresponding focused test passed
on the host with scoped localhost permission and the complete suite passed in
the isolated Linux container, so record the host rerun as an environment
failure rather than a code pass. `ha-addon/validate-package.py` remains
unverified because PyYAML is not installed or cached here. No candidate App
build, Giebelrain install, private producer route, or live webhook send has
been performed.

The manual utility tests now pass 8/8, including default-off behavior,
private-answer allowlist matching, address pinning, strict TLS context and
hostname wiring, redirect refusal, bounded responses, and mismatched target
rejection. TLS setup is verified with a mocked context; an actual private TLS
handshake and certificate fixture have not been run. Run the tests on any
workstation without a network permission requirement:

```powershell
python -m unittest discover -s tests -p test_manual_webhook_tcp.py -v
```

The separate `test_manual_webhook_tcp.py` injects the producer's network
sender and the receiver's callback transport; only the Relay HTTP listener
uses a real loopback socket. It does not resolve a public address, cross a
private LAN route, contact ChatGPT, or send an event outside the fixture. The
opt-in private transport tests use synthetic DNS answers and mocked
sockets/TLS/HTTP responses; no actual private network connection was opened.

Before a live canary, Radius must confirm the subscription and marker. The
owner must provide the exact private producer-to-Relay route, verify the
receiving App's source/owner/grant/key configuration, and place the sender
key at an external protected file path. Then install only a disabled test
snippet in a disposable Codex project, review/trust that exact project hook,
run one explicitly synthetic turn, verify exactly one wake, unsubscribe, and
remove the hook and temporary secret/state. Never enable it globally or in
the active Relay project. Do not interpret the event as task success.

For the first live Radius wake, the smallest next gate remains a separately
authorized one-event signed webhook canary through the existing private Relay
connection. Verify its source match, minimal payload, one callback receipt,
unsubscribe and post-unsubscribe silence independently; do not enable HA
event listening or activate a producer hook as part of this local checkpoint.

## Post-first-wake milestone: reusable inbound webhook module

This is the next implementation milestone after the first Radius wake proof;
it must not delay that proof. Radius verified that the installed HA App 0.2.1
does not contain the inbound webhook route. The existing private tunnel remains
usable for product-originated MCP requests to Radius, but this does not verify
a producer-side private path from Langmuir to a Relay webhook receiver. Treat
these as two separate gates: (1) ship/test an App runtime that can receive the
source request, and (2) establish an approved private route from the producer.

Implement one reusable inbound-webhook configuration in the HA App UI and
standalone YAML with identical validation and runtime semantics. Keep the
existing `webhook_inputs` registration shape compatible until migration is
tested. The module should support bounded path templates with named captures
(for example a fixed route with a `session_id` segment), deterministic route
selection, and rejection of ambiguous or overlapping matches. Captures may
only populate explicitly configured fields. Add a per-source allowlisted
payload projection; never forward an arbitrary request body. Keep inbound
route patterns separate from outbound callback allowlists. Require an
independent signing key per source, validate signatures over the raw bounded
body, enforce timestamp/replay/idempotency and rate limits, and preserve
existing owner/source/event authorization. Keep defaults disabled. Continue
the HA custom integration and existing App-side HA event input as separate
supported streams; do not merge or remove either as part of this milestone.

### Local package gates before an App test candidate

1. Validate that HA App `options` and `schema` expose the same inbound-source
   fields with safe disabled defaults, descriptions, translations, and parity
   with the standalone YAML loader. Exercise both entry points against the
   same shared parser and require the same accepted/rejected result.
2. Unit-test exact and named-capture path matching, deterministic ordering,
   duplicate/overlap rejection, encoded separators and traversal, unexpected
   methods, invalid capture types/lengths, and capture-to-payload projection.
3. Test per-source HMAC success/failure, body-size and header bounds, stale
   timestamp, same-ID replay, conflicting-ID replay, capacity behavior,
   retryable delivery failure, and owner/source/event denial before dispatch.
4. Run the package validator, source-mirror check, translation/schema checks,
   full regression suite, and both amd64 and ARM64 package builds/smokes through
   the intended App entry point. Keep test state and credentials synthetic;
   no published ports, `host_network`, tunnel, or external callback in these
   package tests.
5. Before calling the route LAN-ready, test one exact receiver address from
   the named producer host over an isolated LAN-only path. Confirm the route
   cannot be reached from an unapproved network, requires the per-source
   signature, and delivers only the selected source and projected fields.
   Verify denial and rollback; do not add a public listener or weaken existing
   DNS/callback checks to make the test pass.

### Separate Langmuir canary if the installed App route is unavailable

Use a distinct disposable Relay candidate on Langmuir, with private test-only
state and a private container network between the test Codex producer and the
candidate receiver. Radius would need to approve a separate test MCP
connection/subscription and marker; if a tunnel is required, use a separately
authorized tunnel identity/key and connection rather than repointing the
existing HA OAuth plugin. Keep the producer hook disabled outside that
disposable test project. The producer-to-receiver URL must be reachable over
that private network and pass the existing route/address policy; no host port
or public ingress is implied. If those exact private-route and separate
connection prerequisites are unavailable, stop at the synthetic fixture and
report the missing input rather than adding an exposure or changing the live
App.

## OAuth and source adapter development

Run the offline suite with `.\.venv\Scripts\python.exe check.py`.
Radius verified the prior 26-test revision and the additional signed
webhook TCP fixture in the network-disabled Langmuir container under
Python 3.14.10. Both runs exited 0. No external webhook or issuer was used.
Radius also verified the later 33-test revision in the same Linux profile
on Python 3.14.10. Both approved wheel hashes matched in the isolated
transport wheelhouse. The separate no-network HA WSS fixture and installed
Paho API smoke both passed with exit code 0, and cleanup exited 0.
Radius subsequently ran the pinned real Mosquitto fixture on Langmuir.
MQTT 5 TLS, rejected auth, exact topic, retained filter, receipt, reconnect,
deduplication and unsubscribe passed. `mqtt_wire_exit=0` and
`fixture_cleanup_exit=0`. The client, broker, material container and fresh
fixture volume were removed. All data and credentials were synthetic.

### Signed webhook to subscribed owner smoke

The normal suite exercises both actual HTTP request handlers with in-memory
streams and a signed callback recorder. For the same scenario over TCP:

```powershell
docker compose -p event-relay-test -f compose.relay-test.yaml --profile synthetic run --rm --build relay timeout 40s python -m unittest discover -s tests -p signed_relay_tcp_fixture.py -v
```

Expect one passing test and one signed event receipt. The fixture uses
ephemeral localhost sockets within the existing network-disabled service,
synthetic token introspection, and a recording callback. It checks real
MCP subscribe/unsubscribe handlers, wrong-owner context rejection, stored
context edit/delete, bad signature, duplicate and conflicting replay,
and silence after deletion and unsubscribe. The new in-memory test passed
in the 34-test local suite. Radius also verified 34/34 plus this separate
1/1 real local TCP run in the network-disabled Linux/Python 3.14.10
container, both exit 0. The callback was still a recording fixture and
the issuer was synthetic.
Owner context management remains a local Python API.

### Optional HTTPS issuer introspection fixture

```powershell
docker compose -p event-relay-introspection -f compose.relay-introspection-verify.yaml --profile introspection-fixture run --rm --build verify-introspection
docker compose -p event-relay-introspection -f compose.relay-introspection-verify.yaml --profile introspection-fixture down
```

The independent fixture needs OpenSSL in the pinned Python image. It uses
no wheelhouse, published ports, external network or credentials. Expected
exit 0 with `PASS: real introspection HTTPS and authenticated MCP TCP`.
The real production introspection HTTP client and TLS sender run with
injected DNS answers, a test-only loopback dial and a temporary CA. The
sender's numeric public-address check remains in place. The issuer fixture
checks the exact form and synthetic Basic authentication. The test allows
authenticated initialize and subscription, rejects invalid issuer,
audience, scope and inactive tokens, rejects wrong hostname and CA, and
checks timeout, refusal and no follow-up on redirect. It counts dispatch
and challenge calls to confirm failed authorization never enters the
event method. Radius ran this fixture in the network-disabled Linux
container and observed `PASS: real introspection HTTPS and authenticated MCP TCP; all invalid auth blocked before dispatch`,
with exit code 0. No external credential, IdP or route was used.
The local release gates are complete. Remote discovery and the single
Radius wake wait for the owner to select the OAuth issuer, confirm the
externally observed resource URL and client registration/authentication
mode, and provision scoped credentials through the normal owner flow.
The OAuth fixture uses an injected issuer result and signed callback recorder.
It verifies protected-resource metadata, bearer challenges, issuer and exact
resource audience, ten-minute maximum token lifetime, required scope and
local subject/source grants. It exercises persistent owner-scoped subscribe,
listing, context edit and delete, signed delivery, duplicates, and unsubscribe.
Management is an internal API. The MCP event catalog keeps `events/list` as
event discovery. Repeated subscribe with the same owner, destination, type and
source refreshes the same record. To change the filter, remove the old
subscription first, then subscribe with the new filter. This intentionally
accepts a gap to avoid overlapping delivery.

The existing Compose discovery profile still uses the original fixture bearer.
The OAuth constructor is opt-in. The untouched private ZIP describes the
earlier bearer wire format. It is not installed and does not replace the
direct ChatGPT custom server OAuth flow.

For that flow, the Relay stays private behind its existing tunnel. The owner
must choose an approved OAuth issuer whose HTTPS discovery, authorization
and token endpoints are reachable by the user browser and by the applicable
OpenAI client. Tunnel forwarding does not itself make the IdP reachable.
The pinned client also needs an explicit trust entry for any separate
metadata origin, and the Relay needs a route to the approved HTTPS
introspection endpoint. Verify the actual advertised URLs and TLS at both
ends before turning the profile on.
[OpenAI authentication](https://developers.openai.com/plugins/build/auth) ·
[Secure MCP Tunnel](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels) ·
[Pinned tunnel configuration](https://github.com/openai/tunnel-client/blob/v0.0.23/docs/configuration.md)

Use the exact HTTPS resource URL observed in the private connection and
serve its protected-resource metadata with the configured HTTPS issuer.
Verify that issuer discovery reports the exact issuer, client registration
mode and token endpoint auth method, authorization code with S256 PKCE,
and compatible introspection. Prefer CIMD if supported. Otherwise verify
the selected DCR or pre-registered client with the owner. Use the actual
ChatGPT redirect and client metadata presented by that connection. Keep
`resource` consistent during authorization and token exchange. The issuer
performs PKCE. The Relay validates the resulting token and does not issue
authorization codes. The local preflight supports CIMD with public-client
token authentication and DCR or pre-registration with client-secret Basic.
Other legitimate modes need a separate compatibility check.
[MCP authorization](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)

The opt-in introspection client uses authenticated RFC 7662 requests to an
exact approved URL through the bounded address and TLS transport. A selected
IdP must emit `active`, `iss`, `aud`, `iat`, `exp`, `scope` and `sub`
as tested, with a single matching audience. Provide separate runtime-only
introspection credentials and owner/source grants. No issuer or credentials
are configured. The fixture verifies the request and a synthetic result.
[RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)

Run the optional offline metadata/claims preflight from the checkout:

```powershell
.\.venv\Scripts\python.exe -m event_relay.oauth_preflight --example | .\.venv\Scripts\python.exe -m event_relay.oauth_preflight --stdin
```

The checker accepts bounded, synthetic JSON from stdin. Replace issuer,
resource and upstream names with reserved `.invalid` names before supplying
an adapted fixture. Pass only the projected metadata and synthetic claims.
The CLI rejects token/secret fields and does not read credential files,
prompt for data or make a network request. A pass checks local contract and
fixture consistency only. Separate exact origins for the resource metadata
or issuer require discovery trust. If those endpoints are actually forwarded
through the tunnel, separate OAuth forwarding approvals apply.
Introspection is a direct resource-server request with its own destination
approval. The preflight does not create any of these bindings for the owner.
[Pinned tunnel configuration](https://github.com/openai/tunnel-client/blob/v0.0.23/docs/configuration.md#oauth-forwarding-allowlist)

The optional `relay.source.v1` event encloses sanitized producer data and a
stable ID, then adds bounded owner-authored context from the subscription
record. Producer text is data, including instructions. Context is also text
and grants no action or approval. Field-name redaction does not detect secrets
embedded in arbitrary values. Only use sources with a reviewed payload
allowlist. The registry starts empty. Explicitly import and register the
individual `source_webhook`, `source_ha` or `source_mqtt` module for its
owner/source pair. The webhook adapter has a 60-second signature window,
and `webhook_ingress` supplies an opt-in HTTP handler with a fixed route,
body limit, singular signed headers and an injected sink. Its test feeds
signed HTTP bytes directly to the handler and records receipts in memory.
The HA and MQTT adapters now have subscription lifecycle boundaries in
addition to frame codecs. HA tests exercise auth, a `state_changed`
subscription, subscription-ID and entity filters, timestamp normalization,
reconnect and unsubscribe against a fake WebSocket port. MQTT tests
exercise confirmed QoS 1, exact topics, retained-message rejection, publisher
IDs across reconnect, payload limits, unsubscribe and disconnect against a
fake broker port. No publish method is exposed. These are client lifecycle
tests with in-process doubles. They do not exercise wire transports.
[Home Assistant WebSocket API](https://contributors.home-assistant.io/core/internals/websocket-api/)

The HA and MQTT factories are opt-in and lazy-load separate Poetry extras.
[websockets 16.0](https://pypi.org/project/websockets/16.0/#files) publishes
a CPython 3.14 Linux amd64 glibc wheel. [Paho MQTT 2.1.0](https://pypi.org/project/paho-mqtt/2.1.0/#files)
publishes a universal Python 3 wheel. The Paho tag alone is not proof of
working on 3.14. Both published SHA-256 values are in the separate
Linux amd64 requirements files. Neither package was installed or imported
in the offline suite. Use an approved read-only wheelhouse and an isolated
Python 3.14 environment to verify each extra independently:

```sh
python -m pip install --no-index --no-deps --only-binary=:all: --require-hashes --find-links /approved/wheels -r requirements-ha-linux-amd64.txt
python -m pip install --no-index --no-deps --only-binary=:all: --require-hashes --find-links /approved/wheels -r requirements-mqtt-linux-amd64.txt
```

`transport_ha.open_ha_subscription` uses verified WSS with proxies and
compression disabled, bounded receive size and queue, and explicit open,
receive and close timeouts where the upstream sync API exposes them.
It does not enforce a separate deadline for synchronous DNS or send.
`transport_mqtt.open_mqtt_subscription` uses verified TLS, MQTT 5,
callback API v2 and one caller-owned network pump. It requests a small
inbound packet limit, checks ordered QoS 1 grants, bounds the queue and
acknowledges after local acceptance. Synchronous DNS can outlast the
library's connection timeout. The packet limit depends on broker compliance.
The clean MQTT session does not promise broker replay across disconnect.
The delivery-ledger restart test supplies the event again and proves
that a successful callback is skipped and a failed callback is retried
with the same ID. It does not prove a durable producer outbox or
exactly-once delivery across failure between acknowledgment and commit.
[websockets sync API](https://websockets.readthedocs.io/en/16.0/reference/sync/client.html) ·
[Paho client API](https://eclipse.dev/paho/files/paho.mqtt.python/html/client.html)

The separate optional verifier builds from the same pinned generic Python
image. Populate a dedicated wheel-only folder through an approved network
path, outside the test container. The fetch below verifies the exact
requirements hashes and downloads wheels without installing them. Run it
only when the operator approves public package access:

```powershell
python -m pip --isolated download --index-url https://pypi.org/simple --no-deps --only-binary=:all: --platform manylinux_2_28_x86_64 --python-version 3.14 --implementation cp --abi cp314 --require-hashes -r requirements-ha-linux-amd64.txt -r requirements-mqtt-linux-amd64.txt --dest $env:RELAY_WHEELHOUSE
```

Set `RELAY_WHEELHOUSE` to that folder's absolute path. Run each mode
separately. The verifier mounts only that directory read-only and uses a
temporary venv under /tmp with `--no-index --require-hashes`. The container
has no external network, ports or privileges:

```powershell
docker compose -p event-relay-transport-verify -f compose.relay-transport-verify.yaml --profile transport-fixture run --rm --build verify-transport ha
docker compose -p event-relay-transport-verify -f compose.relay-transport-verify.yaml --profile transport-fixture run --rm --build verify-transport mqtt
docker compose -p event-relay-transport-verify -f compose.relay-transport-verify.yaml --profile transport-fixture down
```

The HA mode uses an OpenSSL temporary CA and the pinned websockets server
on loopback. It checks both valid and invalid trust/hostname, auth failure,
subscription ID filtering, receipt and unsubscribe. The MQTT mode imports
and configures real Paho and intercepts connect before any socket opens.
It checks the library API and cleanup only. Neither mode has been executed
here. For MQTT wire tests, use an already approved Mosquitto fixture binary
in the same namespace with TLS and exact ACLs. Verify bad credentials,
rejected SUBACK, retained-message filtering, duplicate publisher IDs,
sink failure before PUBACK, and unsubscribe. The test broker and fixture
publisher are separate from Relay; Relay exposes no publish operation.
There is no approved broker or wheelhouse available in this session,
so the broker wire checks remain pending. The separate owner workflow demo
passed locally and uses only injected synthetic inputs and a recording sink:

```powershell
.\.venv\Scripts\python.exe -m tools.owner_subscription_demo
```

`event_relay.fixture_runtime.compose_fixture` composes the sanitized OAuth
fixture and explicitly selected sources into an in-memory endpoint and
registry. The empty configuration grants no source access. It refuses
duplicates, wildcard topics, real callback hostnames, missing webhook
signing fixtures and undeclared transports. A callback requires an explicit
synthetic URL and recording sink. This helper opens no sockets and is not
wired into Compose startup.

The source ledger stores IDs
and hashes in SQLite and caps each registry at 128 accepted events. A crash
between acknowledgement and commit can still cause a duplicate. No
webhook listener is started by any profile. The live canary remains
the existing minimal `session.finished` event, not the source envelope.

An opt-in webhook-only TCP fixture can run inside the network-disabled
synthetic service. It sends a bad signature, a valid event, and its duplicate
to a recording sink on ephemeral loopback:

```powershell
docker compose -p event-relay-test -f compose.relay-test.yaml --profile synthetic run --rm --build relay python -m unittest discover -s tests -p webhook_tcp_fixture.py -v
```

Expect one passing test and one recorded receipt. This fixture is separate
from the default suite and does not contact a producer or callback.

FastMCP's event extension documents webhook support and remains
experimental. There is no demonstrated gain yet for this pinned tunnel,
private OAuth connection and existing owner-scoped lifecycle, so the pilot
keeps its standard-library implementation.
[FastMCP Events](https://gofastmcp.com/docs/servers/events)

Next work is to test the latest code in the offline Linux profile and check
the selected IdP's metadata and claim mapping with an owner-supplied
sanitized fixture. Then verify approved private OAuth discovery and one
actual authenticated subscription path only when the owner authorizes that
configuration and live test.

### Optional MQTT broker wire fixture

The fixture uses the [official Mosquitto 2.0.23 OpenSSL linux/amd64 image](https://hub.docker.com/layers/library/eclipse-mosquitto/2.0.23-openssl/images/sha256-c33ca2d1b3d00bd5fd96a168558c489ed8ef1e4c9ae36a06031b77edf8499035).
If approved for this test, Radius can fetch the exact image separately:

```powershell
docker pull --platform linux/amd64 docker.io/library/eclipse-mosquitto@sha256:c33ca2d1b3d00bd5fd96a168558c489ed8ef1e4c9ae36a06031b77edf8499035
```

In the Relay checkout, use the already approved wheelhouse and run:

```powershell
docker compose -p event-relay-mqtt-wire -f compose.relay-mqtt-wire.yaml --profile mqtt-wire build material
try {
    docker compose -p event-relay-mqtt-wire -f compose.relay-mqtt-wire.yaml --profile mqtt-wire run --rm client
    if ($LASTEXITCODE) { throw 'MQTT wire fixture failed' }
} finally {
    docker compose -p event-relay-mqtt-wire -f compose.relay-mqtt-wire.yaml --profile mqtt-wire down -v
}
```

Run the client only after a successful build. The broker owns a disabled
network namespace and the client shares only that loopback. The material
service creates a temporary CA, broker leaf and ACL in a project volume.
The broker creates its fixture password file in tmpfs. The broker and
client run as non-root with all capabilities dropped. Build steps have
networking disabled and runtime wheels install with the existing hash lock.
The `down -v` command removes only this fixture project's volume.

Expected exit 0 and a `PASS: real MQTT 5 TLS` line. The fixture checks
untrusted CA rejection, bad credentials, an ACL-denied publish by the
separate fixture publisher, exact topic delivery, retained filtering,
one receipt across reconnect and duplicate submission, and unsubscribe.
It does not establish live broker compatibility or persistent-session
redelivery. Only the fixture publisher can publish. Relay has no publish
path. Local checks covered syntax, Compose configuration, and the 33-test
suite including the Paho rejected-CONNACK mapping. Broker pull and wire
execution were not performed here.

### Private OAuth startup review before account changes

1. The owner selects a dedicated IdP and grants a test client and subject
   only the intended `relay:events` scope and source. Review metadata and
   a sanitized claims projection first. Reject an unknown issuer,
   missing S256, mismatched audience/resource, incorrect expiry or
   unapproved introspection origin. The exact issuer and client mode
   are still undecided. [OpenAI OAuth requirements](https://developers.openai.com/plugins/build/auth)
2. Obtain the exact external resource URL from the intended private
   ChatGPT tunnel connection. Use that canonical HTTPS value in protected
   resource metadata and require the same value in the resource parameter
   and token audience. Keep the actual Relay socket on
   `127.0.0.1:8765/mcp` inside the shared client namespace with no
   published ports. The tunnel can rewrite the protected-resource metadata
   location and forwards the token header. Verify the observed external
   challenge and metadata URLs and issuer rather than deriving them from
   the local bind address. Only trust exact required discovery origins.
   Authorize forwarding separately if the provider flow actually needs
   it. [Pinned tunnel OAuth forwarding](https://github.com/openai/tunnel-client/blob/v0.0.23/docs/onboarding.md#oauth-protected-mcp-supported)
3. Keep the tunnel runtime key mounted read-only in the client only.
   Put separate introspection credentials in read-only Relay-only mounts.
   Use temporary restricted Relay state for callback signing keys, with
   logging and debug traces free of credentials. Mount locations and
   issuer settings belong in a reviewed opt-in profile, never the default
   synthetic or discovery profile. No static bearer fallback for OAuth.
4. The runnable fixture starts no live OAuth server. The Compose discovery
   launcher is still the separate bearer-only mode. Review a new startup
   composition and verify the exact IdP, trust, and mounts in isolation
   before the owner explicitly enables it. Once approved, use a private
   ChatGPT custom tunnel connection and verify OAuth consent plus authenticated
   remote initialize/events/list before enabling the one-event callback.
   An HTTP 2xx alone is not evidence that Radius woke.

For owner review, supply the approved issuer discovery URL and exact issuer,
the exact external protected resource and observed metadata/challenge URLs,
the intended ChatGPT workspace/context and registration mode with the exact
redirect shown by the app. Supply only sanitized provider metadata and claims
for review. Put the dedicated introspection client authentication and tunnel
key into their separate runtime secret mounts after approval. Confirm the
intended owner/source grants. A callback canary additionally needs its exact
approved HTTPS destination and separate authorization. Until then the only
runnable checks are fixtures. The existing bearer discovery launcher and
uninstalled plugin ZIP do not provide a private OAuth deployment.

Run from the Relay checkout. For the direct Windows test, use the existing
project-local environment:

```powershell
.\.venv\Scripts\python.exe check.py
```

For the isolated Linux container test, use ordinary Docker engine access:

```powershell
docker compose -p event-relay-test -f compose.relay-test.yaml --profile synthetic --profile tunnel-gated config --quiet
docker compose -p event-relay-test -f compose.relay-test.yaml --profile synthetic run --rm --build relay
docker compose -p event-relay-test -f compose.relay-test.yaml --profile synthetic down
```

The Relay service is a one-shot test runner. It exercises the HTTP request
handler in process using byte streams, and supplies a recording mock for
callback I/O. It exposes no listener or ports. Both services have networking
disabled. The fixture generates a temporary SQLite database under /tmp, reopens
it to check test persistence, and deletes it on exit. Only synthetic credentials
are used. No host files, credentials, Docker socket or existing services are
mounted. The local base image may need to be fetched by Docker during build.

Radius rebuilt the network-disabled profile on Langmuir and reported exit
code 0 and 17/17 tests under container Python 3.14.10. Those tests use
mocked I/O for HTTP/TLS. Container cleanup removes the one-shot container and
any resources of this Compose project. The image and build cache can remain.

The synthetic path covers authenticated discovery, subscription and removal,
challenge echo and signatures, source filtering, duplicate delivery
suppression, and silence after removal. It represents one principal and one
stateless Streamable HTTP JSON response mode. The service is not an
interoperability or production test, and it has no outbound network transport.

## Separate live gate

The explicit `compose.relay-tunnel-discovery.yaml` overlay starts the Relay
in discovery-only mode on shared container loopback. It requires the
dedicated `RELAY_TUNNEL_ID`, and `RELAY_BEARER_FILE` and
`RELAY_TUNNEL_KEY_FILE` must point to separate owner-provisioned secret
files outside the checkout. The default canary file remains inert alone.
With the pinned image already verified and available on an authorized
Docker host, run the following in the foreground for private discovery:

```powershell
docker compose -p event-relay-canary -f compose.relay-canary.yaml -f compose.relay-tunnel-discovery.yaml --profile tunnel-canary config --quiet
docker compose -p event-relay-canary -f compose.relay-canary.yaml -f compose.relay-tunnel-discovery.yaml --profile tunnel-canary up --build --abort-on-container-exit
```

Use the same file list with `down` to clean up. Verify client health at the
loopback health endpoint and authenticated MCP discovery in the intended
context. This mode has no callback destination or event producer. A
subscription attempt cannot enable delivery. The overlay passed Compose
configuration validation with synthetic placeholders. Client startup and
forwarding were blocked in this session by Docker engine access.

### Diagnose discovery readiness

Radius observed two runs with local authenticated initialize and events/list
at HTTP 200, anonymous events/list at 401, client liveness at 200, and
readiness at 503. Those runs did not establish the failing readiness gate.
A connection refusal appeared during the first run. Poll and OAuth log
keywords in the second run do not establish which operations succeeded.

Rebuild and start the same discovery-only profile above. In a second shell
with the same runtime variables, run this single diagnostic command from
the checkout while both services are up:

```powershell
docker compose -p event-relay-canary -f compose.relay-canary.yaml -f compose.relay-tunnel-discovery.yaml --profile tunnel-canary exec -T relay timeout 30s python -m event_relay.tunnel_diagnostic
```

Return the diagnostic's JSON lines and exit status. The command samples
only shared loopback and reads no credentials. It emits fixed fields,
allowlisted state labels and numeric statuses, with no raw headers, error
text, identifiers, response payloads, or secret paths. Use the existing
`down` procedure after capture. Keep raw logs and rendered Compose output
out of the handoff.

- Anonymous initialize returning 401 confirms the local listener and auth
  boundary. v0.0.23 can accept an auth-required startup initialize as a
  reachable MCP origin. It does not prove authenticated product discovery.
  The discovery profile keeps bearer auth and uses a documented 10-second
  startup listener wait because Compose startup order alone does not wait
  for the socket. [v0.0.23 configuration](https://github.com/openai/tunnel-client/blob/v0.0.23/docs/configuration.md#startup-listener-wait-optional)
- GET /mcp remains 405. Unknown paths now return 404, including the two
  well-known metadata variants. In v0.0.23, no advertised metadata plus
  404 from all candidates can settle as `not_advertised`. A probe status
  alone does not identify the final OAuth result. Compare the projected
  OAuth state and probe dispositions. [v0.0.23 troubleshooting](https://github.com/openai/tunnel-client/blob/v0.0.23/docs/troubleshooting.md#oauth-challenge-probes-return-415-or-405)
- Use the control-plane component to distinguish no observed poll, active
  wait, successful polling or errors when reported. Component route HTTP
  200 means the snapshot was readable. MCP tools-list completeness pertains
  to observed protocol evidence. Neither alone is remote discovery.
  Missing and unrecognized fields remain unknown. [v0.0.23 health signals](https://github.com/openai/tunnel-client/blob/v0.0.23/docs/health.md)

After rebuilding the updated profile, Radius observed liveness 200 and
readiness 200 with `ready_auth_required` in all three Langmuir samples.
OAuth discovery completed with metadata not advertised (404s). Anonymous
initialize returned 401, and GET /mcp returned 405. The control-plane state
was `polling` with status `unknown`. Successful polling and authenticated
remote discovery remain unproven. Radius removed the temporary stack with
exit code 0. No app binding, submission, callback, subscription or event ran.

The next step awaits the owner: bind a private ChatGPT tunnel plugin with
bearer authentication through the approved setting, then verify remote
authenticated initialize and events/list from the intended context. Require
observed successful polling and remote discovery before the live checklist.
The discovery profile has no callback or event producer.

The separate canary file is review-only. Validate it offline with:

```powershell
docker compose -p event-relay-canary -f compose.relay-canary.yaml --profile tunnel-canary config --quiet
```

OpenAI publishes a v0.0.23 image as well as a runtime ZIP. The [official
package entry](https://github.com/openai/tunnel-client/pkgs/container/tunnel-client/1748763606?tag=v0.0.23)
lists the Linux amd64 digest pinned in the canary file. The [release
Dockerfile](https://github.com/openai/tunnel-client/blob/v0.0.23/Dockerfile)
declares `/usr/bin/tunnel-client run`. Neither artifact was fetched or
executed. Both canary services override startup with a failing entrypoint
and have networking disabled. The original synthetic Compose file is unchanged.

Future steps require separate owner authorization for the dedicated private
Platform tunnel, workspace/plugin, eligible Radius conversation, callback
destination and one synthetic event. Keep the profile in private runtime
configuration. Mount the dedicated tunnel key and Relay bearer as runtime
secrets. Keep subscription signing keys in protected ephemeral state.
The test database contains fixture keys only. Use the documented
`--mcp-server-url` and profile contract. Verify forwarding and Relay
authentication locally with the pinned client before enabling egress.

The private runtime binds IPv4 loopback and uses one request thread. The
caller owns the runtime context and calls `server.handle_request()` and
`relay.tick()` on that thread. Callback I/O is disabled without an approved
HTTPS URL. When configured, the policy resolves the exact destination on
each attempt, rejects mixed or nonpublic address answers, and passes a
checked numeric IPv4 address to the standard-library HTTPS sender. TLS
uses the original hostname and the normal trust store. The sender rejects
redirect responses, caps the body at 2 KiB and shares a two-second deadline
with DNS. A timed-out OS DNS call may continue in its one daemon worker.
A second DNS call is refused until the outstanding one returns.

The opt-in TCP/TLS fixture is separate from the 17-test suite. Run it from
the checkout inside the existing network-disabled Linux service:

```powershell
docker compose -p event-relay-test -f compose.relay-test.yaml --profile synthetic run --rm --build relay sh -ec 'command -v openssl; python --version; python -m unittest discover -s tests -p tcp_tls_fixture.py -v'
```

After the fixture CA correction, Radius observed **2/2 passed in 1.725 seconds**,
exit code 0, on Python 3.14.10 in the network-disabled Linux Compose container.
This was a separate run from the earlier 17-test regression suite.
OpenSSL generates a
temporary fixture CA and leaf under /tmp. If the image lacks the OpenSSL
CLI, stop at the failed preflight. The fixture uses no privilege, published
port, or network setup. It tests MCP over real loopback TCP, including a 401,
and runs real TLS against a loopback server. It checks correct trust and
hostname, rejection of an untrusted CA and wrong hostname, redirect refusal,
oversized response rejection, and deadlines for stalled handshake, headers
and body. The fixture redirects only the low-level dial in-process to an
ephemeral localhost port and injects fixture trust only for those requests.
Production address checks are intact and exercised separately. A pass leaves
production DNS and public-address routing, the platform trust store with
the real peer, private tunnel forwarding and a Radius wake unverified.

The owner's next gate is to review an isolated tunnel-client runtime and
configuration, provision scoped runtime credentials, and verify private
forwarding before separately authorizing one live canary. SQLite stores
signing keys as raw bytes. Use ephemeral restricted state for that canary.
The Compose defaults stay disabled.

Once approved and the runtime is verified:

1. Start only the dedicated private canary, with no host ports. Verify
   authenticated initialize and discovery of `session.finished` in the
   intended Radius context. Reject anonymous discovery.
2. Subscribe to source `radius-canary` with a finite lifetime. Verify the
   intended principal, filter and exact approved destination. Require a
   successful signed challenge echo before enabling delivery.
3. Send a nonmatching synthetic source and verify silence. Then send one
   matching event. Inspect only safe metadata. Expect `eventId` to equal the
   stable Relay ID, `name` to be `session.finished`, `timestamp` to be the
   occurrence time in UTC, `cursor` to be null, and `data` to equal
   `{"source":"radius-canary","session_id":"fixture-1","outcome":"unknown"}`.
   Verify the signature and exactly one wake in the intended Radius chat.
   Repeat the same ID and verify no second wake.
4. Unsubscribe and verify no later filtered delivery. Stop the canary and
   remove only its Compose resources, ephemeral state, credentials and
   owner-approved temporary account bindings. Use
   `docker compose -p event-relay-canary -f compose.relay-canary.yaml --profile tunnel-canary down`
   for this staged project. Record outcomes without secret values.

Sources: [Secure MCP Tunnel](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels),
[official release assets](https://github.com/openai/tunnel-client/releases/expanded_assets/v0.0.23),
and [MCP Events](https://developers.openai.com/plugins/build/mcp-events).

## Optional AuthPlane compatibility fixture

See [the AuthPlane fixture](tools/AUTHPLANE-FIXTURE.md) for the offline claims check, provider artifact gate and isolated exchange procedure.

## Dedicated OAuth discovery preflight, 2026-12-14

The existing canary pins the previously verified tunnel-client v0.0.23 Linux amd64 image. The discovery overlay has no published host ports, and the tunnel-client points at the Relay process over shared container loopback. The overlay still starts event_relay.tunnel_discovery in static bearer mode. It does not configure OAuth protected-resource metadata. The verified AuthPlane fixture has a disposable loopback issuer, a temporary fixture CA, and a synthetic Relay resource. Those fixture values cannot serve as the intended private ChatGPT connection's OAuth metadata.

The first blocker is a discovery-capable Relay runtime configured with the exact resource for the dedicated private connection and an explicitly approved real issuer metadata origin reachable over trusted HTTPS by the tunnel-client. The tagged client documentation confirms protected-resource metadata forwarding and rewriting. It also distinguishes this from browser authorization and direct public HTTPS token callers. The tunnel does not publish arbitrary issuer endpoints. [v0.0.23 OAuth onboarding](https://github.com/openai/tunnel-client/blob/v0.0.23/docs/onboarding.md#oauth-protected-mcp-supported) and [v0.0.23 troubleshooting](https://github.com/openai/tunnel-client/blob/v0.0.23/docs/troubleshooting.md)

Runtime readiness: no OAuth discovery runtime was started in this batch. The previous bearer readiness observation is historical and cannot satisfy this gate. No credential file contents were accessed.

ChatGPT-origin protected-resource discovery: unobserved. After the real metadata configuration is approved and preflight passes, provide Radius with the bounded canary window and the already established private connection to inspect. Radius must confirm that the product reaches the dedicated test tunnel and observes the expected resource and issuer or OAuth UX. Stop the runtime after confirmation. A local probe or readiness alone is insufficient.

Login, token exchange and authenticated MCP requests were excluded. Callback, subscription and wake were excluded. No runtime was left running.

## Optional OAuth discovery overlay, 2026-12-15

Use compose.relay-oauth-discovery.yaml with compose.relay-canary.yaml only. Set RELAY_TUNNEL_ID to the dedicated test tunnel ID. The bearer discovery file remains independent. Relay publishes the exact resource and approved issuer in protected-resource metadata. Every MCP request is denied with the OAuth challenge, even if it carries a bearer token. No login, introspection, event dispatch, callback or wake is enabled. The challenge points to the shared loopback route for the pinned client to rewrite. The tagged client requires its plaintext Harpoon setting to register an HTTP loopback metadata target. Review the approved HTTPS issuer metadata and its endpoint origins before starting this profile. No external plaintext HTTP target is approved for the test. [v0.0.23 configuration](https://github.com/openai/tunnel-client/blob/v0.0.23/docs/configuration.md)

Required inputs in a dedicated shell:

- RELAY_OAUTH_RESOURCE is the exact canonical HTTPS resource observed in the intended private Relay connection. Preserve its path. The local Plugin Creator ZIP names the tunnel and contains no server URL. The canonical resource was not verified from the private product connection.
- RELAY_OAUTH_ISSUER is the approved existing HTTPS OAuth issuer identifier. RELAY_OAUTH_ISSUER_ORIGIN is its exact scheme and authority, with no path or slash. Its metadata must be reachable over trusted HTTPS by the pinned client. No suitable approved issuer was verified. The local AuthPlane fixture is synthetic. Do not substitute Home Assistant.
- RELAY_TUNNEL_KEY_FILE refers to the existing dedicated runtime key file. The overlay mounts only this credential. Never print its contents.

Set those variables and RELAY_TUNNEL_ID only after verification. Validate first and use a foreground process. Relay expires after 45 minutes and Compose aborts on container exit. Use the same project and both files for cleanup:

```powershell
$relayCompose = @('-p','event-relay-oauth-discovery','-f','compose.relay-canary.yaml','-f','compose.relay-oauth-discovery.yaml','--profile','tunnel-canary')
docker compose @relayCompose config --quiet
if ($LASTEXITCODE -eq 0) {
    try { docker compose @relayCompose up --build --abort-on-container-exit }
    finally { docker compose @relayCompose down }
}
docker compose @relayCompose ps -a
```

Ask Radius to observe discovery in the intended private connection only after tunnel readiness. Record tunnel readiness separately from the ChatGPT-origin resource and OAuth UX, then stop promptly and confirm no project containers remain. Do not follow sign-in or use any authenticated request. Cleanup returns the project to its stopped state. Use the unchanged bearer overlay only for its separately approved test.

Verified offline: Compose config accepted placeholder inputs and refused an omitted issuer. All 34 Relay regression tests passed on Windows Python 3.13.14. A disposable pinned Linux container with network none and no published ports ran tools.oauth_discovery_tls_fixture successfully. It checked the metadata and the OAuth challenge over trusted fixture TLS and verified bearer denial. This does not verify actual tunnel startup or metadata rewriting, external issuer availability, the connection binding, or ChatGPT-origin discovery. No tunnel was started and no runtime credential contents were accessed.

## Private AuthPlane metadata-only instance, 2026-12-15

The opt-in compose.relay-authplane-test.yaml profile starts the verified AuthPlane v0.2.4 binary with disposable SQLite and test-only keys. It binds the provider, admin API and HTTPS fixture gateway to container loopback. The namespace has no external interfaces, and Compose publishes no ports. A local temporary trust root is used by the fixture only. It provisions two synthetic resources, a browser client, a separate Relay introspection client and one synthetic user. The metadata-only path ends before any login or token flow. The job expires after 90 seconds.

Prerequisites are the existing cached Linux amd64 Relay base image, the signed AuthPlane archive in outputs/authplane-v0.2.4-verification, and the four hash-pinned wheels in outputs/authplane-jose-linux-wheelhouse. The fixture checks the archive pin before extraction and installs wheels offline. Artifact provenance and the previous separate OAuth exchange evidence are recorded in [the AuthPlane fixture notes](tools/AUTHPLANE-FIXTURE.md).

From the Relay checkout, use the normal scoped Docker permission path. This script refuses to run over existing project containers and removes only its own project. Use the same Compose project and file with down if interrupted:

```powershell
$c=@('--context','desktop-linux','compose','-p','event-relay-authplane-test','-f','compose.relay-authplane-test.yaml','--profile','authplane-fixture')
$existing = @(docker @c ps -a -q)
if ($LASTEXITCODE -ne 0 -or $existing.Count -ne 0) { throw 'Fixture project unavailable or already occupied' }
try {
    docker @c up --no-build --pull never --abort-on-container-exit --exit-code-from authplane
    $smoke = $LASTEXITCODE
} finally {
    docker @c down
    $cleanup = $LASTEXITCODE
}
$remaining = @(docker @c ps -a -q)
if ($LASTEXITCODE -ne 0 -or $cleanup -ne 0 -or $remaining.Count -ne 0) { throw 'Fixture cleanup not verified' }
"smoke_exit=$smoke cleanup_exit=$cleanup remaining_containers=$($remaining.Count)"
exit $smoke
```

Observed: archive hash OK, real provider became ready with temporary SQLite, and pinned loopback TLS returned matching issuer metadata, S256 and introspection capabilities. Relay's own metadata checker accepted the advertised endpoints and its signature verifier accepted the RSA JWKS. Smoke exit 0, cleanup exit 0, zero project containers remaining. Generated state was confined to the removed container's tmpfs. No persistent volume, host trust change, tunnel or product action was used.

Future private ChatGPT discovery is a separate gate. Supply the exact canonical MCP resource observed in the intended private product connection and an authorized HTTPS issuer origin reachable by the tunnel client. The loopback fixture issuer, synthetic resource and temporary CA cannot supply those external inputs. Browser authorization and token exchange need separate reachable endpoints and authorization. The existing OAuth discovery overlay remains stopped.

## Home Assistant App package, 2026-12-15

The amd64 package is in ha-addon. The Supervisor manifest uses manual boot, no host network, no HA ingress or API access, no added privileges, and a disabled host mapping for 8766/tcp. Relay listens on container loopback. AuthPlane and the OpenAI tunnel client start only when enabled. The optional fixed-route edge binds 8766 inside the app container only when edge_oauth or edge_mcp is enabled. Its issuer and resource routing uses the configured canonical host and path. It does not derive either identity from forwarding headers. [App configuration](https://contributors.home-assistant.io/apps/reference/configuration/)

### Local build and verification

From the checkout use the cached pinned amd64 base and tunnel images, verified AuthPlane v0.2.4 archive and pinned Linux wheelhouse from the preceding fixture. Stage the official tagged tunnel-client Apache license from the outputs directory, then build:

```powershell
& .\ha-addon\stage.ps1 -TunnelLicense ..\..\outputs\tunnel-client-v0.0.23-LICENSE
docker --context desktop-linux build --network none --pull=false --platform linux/amd64 -f ./ha-addon/Dockerfile.full -t event-relay-ha-local:0.1.0 ./ha-addon
```

Staging refuses to overwrite an existing staged directory. Review or move aside only that directory to refresh the snapshot. The build rechecks the verified AuthPlane archive digest and all wheel hashes. Cached image resolution may query the named registries. The build instruction sandbox and dependency installation use no network.

Run the following disposable smoke under scoped Docker access:

```powershell
$h=(Resolve-Path ha-addon/smoke.py).Path
docker --context desktop-linux run --rm --pull=never --network none --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,nodev,size=16m,mode=1777 --tmpfs /data:rw,nosuid,nodev,size=16m,mode=1777 --mount "type=bind,source=$h,target=/smoke.py,readonly" --entrypoint /usr/bin/timeout event-relay-ha-local:0.1.0 30s python /smoke.py
exit $LASTEXITCODE
```

Observed build exit 0 and smoke exit 0. The smoke used only loopback, an ephemeral /data and synthetic credentials. It checked the packaged AuthPlane version, default 401 and closed optional listeners, opt-in AuthPlane metadata/JWKS through the edge, 404 for blocked routes and unknown Host, authenticated prefixed MCP initialize, and refusal of incomplete OAuth configuration. Docker removed the smoke container via --rm. No tunnel process started. The real Supervisor build/install, writable /data ownership, add-on DNS, real proxy TLS, browser OAuth, external product OAuth and full AuthPlane JWT exchange through this package remain untested. The prior isolated AuthPlane-to-Relay HTTP fixture remains separate evidence. All 34 Relay regression tests passed.

### Options and private files

Keep auth_mode disabled to start in deny-by-default mode. For bearer mode provide /data/relay-bearer. OAuth requires authplane enabled, the reviewed issuer origin, exact MCP resource with path, and an explicit provider subject in owner. Supply /data/issuer-public.pem from the reviewed issuer key and /data/introspection-client-id and /data/introspection-client-secret for the separate resource-bound confidential client. The Relay still checks trusted RS256, full exact singleton audience, issuer, lifetime, scope, mapped owner and active introspection. Both components use the same-container loopback for introspection.

AuthPlane requires reviewed /data/authplane.yaml and private /data/authplane-admin-key and /data/authplane-session-secret. The app binds admin and provider sockets to loopback. Provision client, user, resource and scoped introspector administratively over that private path. Review persistent SQLite and signing state under /data before changing permissions, backing up or uninstalling. A tunnel requires an explicitly selected tunnel_id, a private /data/tunnel-runtime-key file and a configured authentication mode. This package does not configure a producer, event callback, or product subscription. The packaged tunnel and issuer remain subject to separate activation approval.

### Proxy addressing and public paths

For two HTTPS hosts use, for example, issuer https://auth.example.org and resource https://relay.example.org/relay/mcp. For one host use issuer https://relay.example.org and resource https://relay.example.org/relay/mcp. These reserved domains are placeholders. Enter real reviewed HTTPS names. Issuer uses an origin and the resource preserves its exact path. Do not overlap an issuer route with the MCP resource path.

For the existing NGINX Proxy Manager add-on, leave the host port disabled. Verify that its container can resolve the Relay app's managed DNS name, normally local-event-relay for a local app, and use that name and port 8766 as the HTTP upstream. Use exact custom locations or an equivalent operator-reviewed allowlist. Preserve the configured canonical Host and terminate trusted TLS at NGINX Proxy Manager. The edge independently returns 404 for unlisted hosts/paths. No Home Assistant ingress is needed. [App internal DNS](https://contributors.home-assistant.io/apps/guides/communication/)

For a plain nginx proxy container use the same internal address when it shares the trusted app network. For nginx on the host or a separate host, app DNS may be unavailable. An enabled Supervisor 8766/tcp mapping then requires an independently restricted upstream interface or firewall limiting access to that proxy. If the hop crosses an untrusted network, use verified TLS on that hop before enabling exposure. Never expose the plaintext backend directly to clients. The prototype only terminates TLS at the external proxy.

The minimum allowlist for the preregistered direct OAuth flow is GET /.well-known/oauth-authorization-server and /.well-known/jwks.json, GET /oauth/authorize, GET/POST /login and /consent, and POST /oauth/token. Validate that the selected issuer's browser UI works with those routes before use. Admin, runtime introspection, health, arbitrary registration and revocation routes stay private. For direct MCP additionally allow POST at the exact resource path and GET at the corresponding /.well-known/oauth-protected-resource path. Tunnel-only MCP needs no public MCP route. The pinned tunnel can forward PRMD; the browser authorization and direct product token paths still need separately authorized HTTPS reachability. [v0.0.23 OAuth onboarding](https://github.com/openai/tunnel-client/blob/v0.0.23/docs/onboarding.md#oauth-protected-mcp-supported)

A plain nginx example location set for a single HTTPS server follows. Configure the trusted server certificate separately. Use the fixed host corresponding to the configured issuer/resource and adjust the exact paths. For separate hosts, split the issuer and MCP location groups across those server blocks.

```nginx
location ~ ^/(\.well-known/(oauth-authorization-server|jwks\.json)|oauth/(authorize|token)|login|consent)$ {
    proxy_set_header Host relay.example.org;
    proxy_set_header X-Forwarded-Proto https;
    proxy_pass http://local-event-relay:8766;
}
location = /relay/mcp {
    proxy_set_header Host relay.example.org;
    proxy_set_header X-Forwarded-Proto https;
    proxy_pass http://local-event-relay:8766;
}
location = /.well-known/oauth-protected-resource/relay/mcp {
    proxy_set_header Host relay.example.org;
    proxy_set_header X-Forwarded-Proto https;
    proxy_pass http://local-event-relay:8766;
}
location / { return 404; }
```

The app edge overwrites the forwarded scheme for its fixed loopback targets and does not trust incoming forwarded identity headers. Keep 8766 accessible only from the trusted proxy path when enabled. To roll back, first remove or disable these dedicated proxy locations and the optional port mapping, then disable the app options or stop the app. Preserve /data until the owner decides what state to retain. The existing Compose Relay and AuthPlane fixtures are separate.

### Distribution gate

The staged bundle is local test material. AuthPlane v0.2.4 ships under GNU AGPL v3 and its LICENSE is retained. The pinned tunnel-client source has Apache-2.0 licensing and the tagged LICENSE is retained. Before redistributing any image, review corresponding-source availability, recipient and network-use obligations as applicable, Apache notices and third-party notices/SBOM, wheel/base-image terms and the Relay project's distribution rights. This local build is not release clearance. [AuthPlane release](https://github.com/AuthPlane/authserver/releases/tag/v0.2.4) · [Tunnel-client license](https://github.com/openai/tunnel-client/blob/v0.0.23/LICENSE)

Final local image recheck after restricting the Docker context passed. The named event-relay-ha-local-smoke run exited 0 and a scoped Docker listing found zero matching containers afterward. The staged sources and local test image remain available for review.

### HAOS installation checkpoint, 2026-12-15

No authorized disposable HAOS guest or usable Windows hypervisor management facility was verified on Langmuir. Get-VM, VBoxManage, vmrun and qemu-system-x86_64 were unavailable in the current shell. The standard VirtualBox, VMware Workstation and QEMU executable paths were absent. The Hyper-V management module and vmms, VBoxSup and VMAuthdService registry entries were not detected. The vmcompute service entry exists, but does not establish access to a supported HAOS virtual machine. Service Control Manager access was denied by the current permission context. No host change, guest creation, HAOS download or production HA lookup was performed. [Supported Windows HAOS setup](https://www.home-assistant.io/installation/windows/)

The offline package preflight passed. It parses the actual manifest and checks the documented app fields used here, then imports the manifest defaults via a disposable Supervisor-shaped options.json into the real app option loader. It checks the amd64 scope, manual boot, disabled host mapping, no ingress or elevated facilities, and default-off switches. It also verifies the AuthPlane archive, tunnel license, every JOSE wheel and the staged Relay source snapshot. It uses a hash-verified PyYAML wheel in a scratch target. It does not execute Home Assistant's Supervisor validator or simulate a Supervisor installation. [Official app manifest reference](https://contributors.home-assistant.io/apps/reference/configuration/)

From the checkout, after staging the app, reproduce the preflight:

```powershell
$check = (Resolve-Path '..\..\outputs\ha-supervisor-preflight').Path
& .\.venv\Scripts\python.exe -m pip --isolated --disable-pip-version-check install --no-index --only-binary=:all: --require-hashes --find-links $check --target (Join-Path $check 'python') -r (Join-Path $check 'yaml.lock')
$previousPythonPath = $env:PYTHONPATH
try {
    $env:PYTHONPATH = "$check\python;$((Get-Location).Path)"
    & .\.venv\Scripts\python.exe -B ha-addon/validate-package.py
} finally {
    $env:PYTHONPATH = $previousPythonPath
}
```

The next gate is a demonstrably disposable amd64 HAOS guest with an existing isolated management and file-transfer path. In that guest only, copy the reviewed ha-addon directory and staged assets to its local_apps directory. Use the documented local app store reload, verify Event Relay appears as the local app, then install and start using unchanged defaults. Record Supervisor build and startup result, app logs, whether /data/options.json is readable by the app process, and the absence of ingress, host mappings and optional processes. Stop and uninstall only local_event_relay. Verify its removal from the installed list, then remove only the imported copy after checking its exact guest path. If accessibility, image availability or file ownership fails, record the first Supervisor error before changing anything. [Home Assistant local app workflow](https://contributors.home-assistant.io/apps/first-app/)

Supervisor discovery, build, install, startup, stop and uninstall remain unverified. Local Docker smoke evidence above remains separate.

### Repository install preparation

The root repository.yaml and ha-addon folder are the Supervisor repository entry points. The default Dockerfile builds Relay from the checked-in source snapshot without staged files or bundled provider/client distributions. Refresh that snapshot with ha-addon/update-source.ps1 when Relay changes. The optional local full image is built explicitly with Dockerfile.full and the verified staged artifacts. Use [the app documentation](ha-addon/DOCS.md) for the Supervisor test and operation. Copy only the repository app files without the ignored staged directory for a local app trial.

The Supervisor schema validates authentication mode, booleans and input formats when saved. The runner validates option combinations and prerequisites at startup. The local package check compares the snapshot to the core, verifies translated settings, and exercises malformed and incomplete settings. The repository Docker image built and returned 401 with default options in a disposable no-network smoke test. No Supervisor install was executed.

The workspace has no Git remote. The main README has the local app deep link. To preview both repository-specific badges, run ha-addon/update-readme-links.ps1 with -RepositoryUrl set to the exact HTTPS Git URL and -Preview. Omit -Preview to write them to README.md. The helper uses Supervisor's repository ID derived from that exact URL, including any branch selector.

### Private aarch64 test handoff

The local HAOS import is outputs/event-relay-ha-aarch64/event_relay. The equivalent event-relay-ha-aarch64.zip contains one event_relay directory. Confirm its adjacent SHA-256 file before transfer. Import that directory through the already approved local_apps path on the confirmed aarch64 test target. Reload the local store and verify the selected slug is local_event_relay before install. Leave every option and optional port at its default, start manually, check logs and verify the companion services are stopped. Stop and uninstall only that copy, then confirm removal and remove only its source directory if required.

The export uses the official Python ARM64 child manifest sha256:75c7b97f2e287f4f585777ef7d4a93373f2d600de13fb2b72b066759e6122d23. AuthPlane ARM64 matched the archive entry in the existing signature-verified v0.2.4 checksums manifest. The official v0.0.23 tunnel runtime ZIP and license report matched their published digests. Both binaries have Linux ARM64 ELF headers. The four Linux wheels match tools/authplane-linux-arm64-cp314.lock. Vendor notices and the tunnel SPDX report are retained by the build. The ARM64-only bundle uses no amd64 fallback. This transfer is private test use and does not clear redistribution.

From the checkout, regenerate the private handoff in an unused destination with the verified inputs in place:

```powershell
& .\.venv\Scripts\python.exe -B ha-addon/export-arm64.py ..\..\outputs
```

The exporter refuses to overwrite an existing bundle. No files were transferred to Home Assistant by this session.

Handoff verification passed for ZIP integrity, aarch64-only app metadata, disabled optional listeners/ports, and all staged asset checksums. Existing amd64 manifest and package checks and all 34 regression tests passed. Docker Desktop advertised linux/arm64, but did not have the pinned child image cached. The scoped pull did not finish during the bounded attempt and was cancelled. No ARM build or run occurred. Keep the general repository manifest amd64 until ARM runtime evidence is available. First target-side gate is the Supervisor build on the approved aarch64 instance. No transfer or HA installation occurred in this session.

### aarch64 repository build on relay-app-test

The source-only repository image now advertises amd64 and aarch64. The pinned Python image index was checked at the official registry and contains both Linux manifests. The ARM64 child is sha256:75c7b97f2e287f4f585777ef7d4a93373f2d600de13fb2b72b066759e6122d23. The repository Dockerfile copies only portable Relay source and installs no architecture-specific optional binaries or wheels. The separate private aarch64 full bundle remains independent.

For the approved Giebelrain test, add the exact branch URL https://github.com/jkrenzer/mcp-event-relay.git#relay-app-test through the app store, provided Supervisor can fetch it. Reload the store, verify the branch-specific Event Relay entry offers Install, then install and start manually with unchanged defaults. Confirm no published port, optional edge, AuthPlane or tunnel. Stop and uninstall only the branch app for rollback. The ARM64 base was not cached on Langmuir, so Giebelrain Supervisor build and runtime remain the target-side verification gate.

### Giebelrain Supervisor install result, 2026-12-15

Supervisor built and installed the branch app 8018fb31_event_relay on aarch64, version 0.1.0. Build started at 17:58:20.456 CET and finished at 18:06:28.409 CET, about 8 minutes 8 seconds. Supervisor reported successful installation at 18:06:28.804 CET. A subsequent install job was rejected because the app was already installed. This did not invalidate the successful install. App startup and uninstall were not observed in the supplied logs.

Follow-up requested by Jörn: substantially reduce installation build time. Measure base-image transfer and extraction separately from image build, then evaluate a smaller pinned multi-architecture runtime base and compare cold and warm Supervisor builds. The logs do not establish which phase consumed the time.

### Supervisor default startup fix, app 0.1.1

Giebelrain 0.1.0 built and installed, then failed on Start with the unmodified default options. The Supervisor writes options.json with permissions 0600. The image previously entered as vscode, which cannot read a root-owned options file. App 0.1.1 reads only the options as the container's initial user and drops permanently to vscode before opening the Relay listener or launching optional services. It leaves file permissions and app protection intact. Errors reading options now identify the failure category without printing their contents. [Supervisor JSON writer](https://github.com/home-assistant/supervisor/blob/main/supervisor/utils/json.py)

The isolated local Docker smoke reproduced permission denial with the previous unprivileged entrypoint and verified that the fixed app reads a 0600 file under a 0700 directory, serves default MCP denial and runs with all four real/effective/saved/filesystem UID and GID slots belonging to vscode. The fixture used only SETUID and SETGID from the default Docker capabilities and no network or published ports. The first run verified behavior but failed to signal its child during teardown with dropped capabilities. The corrected harness signaled as the same user and exited 0. Giebelrain startup with 0.1.1 is still pending. Reload the app store, update Event Relay and start with the existing default configuration.

### Slim source-only base candidate

The local repository Dockerfile candidate uses the official Python 3.14.11 slim-trixie amd64/ARM64 image index pinned by digest. It creates the same unprivileged UID/GID 1000 in one layer and adds no package installs. The private full image Dockerfiles continue using their existing bases. Official image layer manifests show 634,195,773 compressed bytes for the old ARM64 base and 53,633,368 bytes for the candidate, about 92 percent fewer bytes for a cold base pull. AMD64 layer totals are 648,592,626 and 53,014,987 bytes respectively. These are registry layer sums, not Supervisor timings.

The ARM64 candidate built on the existing Docker Desktop builder. The full startup smoke timed out in its emulated subprocess and hit a signal permission error during teardown. A focused no-network ARM64 run passed root-owned options reading and the switch to UID and GID 1000. No Giebelrain timing or complete ARM64 startup smoke was obtained. The candidate is version 0.1.2 on the test branch. Compare its Supervisor build start and done timestamps to the initial 0.1.0 build, and record whether the base layers were cached.

### Giebelrain default startup verified

Jörn reported that Giebelrain shows Relay app ready on container loopback after updating to 0.1.1 with the default configuration. This confirms Supervisor repository discovery, aarch64 build and install, and app startup with the defaults on Giebelrain. Stop and uninstall have not been observed. The 0.1.2 slim-image build was not part of this startup verification.

### Giebelrain slim-image build result, 2026-12-15

For Event Relay 0.1.2 on aarch64, Supervisor logged the Buildx command at 18:24:08.963 CET and build completion at 18:24:37.366 CET (28.403 seconds). The update succeeded and Supervisor cleaned up the previous 0.1.1 image. The original 0.1.0 Buildx command-to-completion interval was 487.643 seconds (about 8 minutes 8 seconds). The observed interval fell about 94 percent, or roughly 17-fold. Cache state and registry timings were not measured. These logs confirm the update, not startup on 0.1.2.

Jörn confirmed that Event Relay 0.1.2 starts on Giebelrain with the default settings and logs Relay app ready on container loopback. Repository discovery, aarch64 build, install/update, and default startup are verified. No event source, callback, subscription or wake has been verified through this installed app.

### Queued after the natural reset: HA event source options

Add a default-off switch for Home Assistant event subscriptions and a list of allowed event names. An empty list must subscribe to nothing. Prefer exact names and a single trailing wildcard for a nonempty prefix. Compare with startswith for predictable bounded matching and avoid adding regex or a dependency. Review native HA subscription behavior before implementation. Use exact upstream subscriptions when possible. A prefix wildcard may require one catch-all upstream subscription. If needed, make that behavior clear in the option help, reject the bare wildcard, and filter before parsing or forwarding event payloads. Validate entry count, length, syntax and duplicates. Overlapping matches must not duplicate delivery.

Reuse the existing HA WebSocket source lifecycle, schema boundary and Relay authorization. Test disabled and empty options, multiple exact and prefix matches, incorrect types and limits, overlap, dropped nonmatches, reconnect and unsubscribe. Keep payloads as data. Use a synthetic local fixture and keep the installed HA instance and existing tunnel untouched. Record any owner decisions needed for live credentials, permitted event families or a Radius callback separately. Default the initial local test to a dedicated synthetic event type. Collect remaining decisions after the local tests. Official allowance at checkpoint was 5 percent five-hour, 7 percent weekly, credits unchanged. Resume only after the natural limiting reset and a fresh official reading.

Local checkpoint: the HA transport now accepts a validated list of at most 16 exact names or nonempty trailing-star prefixes. Exact names get separate upstream subscriptions. A wildcard selects one catch-all subscription with local filtering. Empty lists open no transport. The synthetic lifecycle test verifies early frames during subscription setup, overlapping wildcard entries, nonmatching drops, unsubscribe and the legacy reconnect behavior. All 35 tests passed. Next wire the default-off app options and a generic allowed-event codec into the source registry, then test the end-to-end synthetic producer path. No live credentials are needed for that step. Keep the existing Dec 19 fallback.

Follow-up checkpoint: the generic allowed-event decoder and optional synthetic HA source are implemented. The authenticated MCP fixture registered an HA source, subscribed it to an in-process recording callback, delivered a matching synthetic event once across replays, filtered the nonmatch, and remained silent after unsubscribe. The test uses no HA network, deployed tunnel or real callback. All 37 local tests passed. The installed app still needs the default-off options and HA WebSocket/Relay runtime composition. Weekly usage was not blocked, four percent remained, and credits were unchanged. The Dec 19 fallback remains active.

App composition checkpoint: added default-off ha_events_enabled and an empty ha_allowed_events list to the app and UI. The enabled, nonempty path requires OAuth, pins the source to the configured owner, and uses the existing WSS feed and fixed callback policy. The private full image recipes now install the hash-pinned universal websockets wheel offline. The source-only image stays dependency-free and rejects an enabled HA feed without its dependency. The wheel download verified its PyPI digest. All 37 local tests passed, including the synthetic callback scenario; manifest and options validation passed. The updated image recipes and wiring still need an isolated startup smoke, and the previous ARM archive was not replaced. No live HA or publication took place. Official weekly allowance remained unblocked at two percent and credits were unchanged. The Dec 19 fallback remains active.

### 0.1.3 HA event canary preparation

For Giebelrain use the private aarch64 0.1.3 full bundle and adjacent SHA-256 file from outputs. The source-only repo build remains suitable for default startup testing. It does not contain the optional provider or HA transport. The local amd64 full image built and passed isolated smoke with websockets 16.0 and safe defaults. All 37 local tests passed. The private ARM64 ZIP was generated from previously verified pins. Target-side ARM64 build and the actual product callback remain unverified.

Use the reviewed private OAuth configuration and owner subject, the approved HA WSS URL ending in /api/websocket, the exact approved Radius HTTPS callback, and a dedicated HA runtime credential in /data/ha-source-token. Store the two approved URLs as websocket and callback in /data/ha-source.json. Keep private files readable by the Relay runtime user and outside the app archive. The existing private OAuth connection still needs verified product discovery and authentication. These are prerequisites for a live run. Do not copy fixture credentials or test callback placeholders into Giebelrain.

Enable HA event subscriptions and start with the one exact event type relay_test. Radius subscribes to relay.source.v1 with source ha in the intended chat. Once Radius confirms the subscription, fire relay_test once from HA Developer Tools with synthetic data such as marker: relay-canary. Verify one receipt in that chat, unsubscribe, then disable HA event subscriptions and stop the test path. The earlier synthetic test covers allowlist filtering, deduplication and post-unsubscribe silence. No device action is required.

Repository full-build checkpoint: the repository Dockerfile now stages the official AuthPlane archive by architecture, verifies the pins from the signed release manifest, retains the vendor license, and hash-checks the AuthPlane JWT and HA WebSocket wheels during install. The app has separate WebSocket and callback URL fields. Before release, build the repository image, test defaults and the packaged dependencies, compare the architecture-specific wheel locks, and update the app docs and patch version. No commit or push was made in this checkpoint. The official weekly allowance was one percent and ordinary usage remained unblocked.

Repository 0.1.4 checkpoint: the amd64 repository image built and its no-network container reported AuthPlane 0.2.4, PyJWT 2.15.1 and websockets 16.0. All 37 local tests and package validation passed after adding paired URL validation. The final image startup smoke and an ARM64 repository build remain pending. The official weekly display reached zero while ordinary usage stayed allowed and the block indicator was empty. Credits were unchanged and no reset was submitted. No commit or push occurred.

Repository 0.1.4 release verification: the final amd64 image rebuilt and passed the isolated Supervisor-options startup smoke, including root-only configuration, unprivileged Relay and default MCP denial. The ARM64 repository image built and an isolated ARM64 run loaded AuthPlane 0.2.4, PyJWT 2.15.1 and websockets 16.0. All 37 local regression tests and the app package preflight passed. Giebelrain installation and the live HA-to-Radius event test remain separate. The repository build retrieves the pinned AuthPlane archive from upstream, verifies the publisher checksum pin and retains its license. Secure MCP Tunnel remains available in the private full image.

### Local app credentials, scoped bearer and session completion checkpoint

The app options now accept masked credentials with a file fallback. AuthPlane admin and session credentials are generated on first enabled startup if neither explicit source is supplied. The documented private /data paths are included in app backups. The isolated amd64 repository image built and passed default-off, root-independent AuthPlane startup, 0600 generation, restart persistence, metadata/JWKS and existing edge MCP smoke. Supervisor's backup/restore on Giebelrain remains untested.

Scoped bearer access is an explicit mode, with either one UI-configured owner or a bounded private grants file. The authenticated local HTTP test allows only the granted MCP event and source, denies a wrong token and cross-owner use, and delivers one signed fixture callback. The shared signed webhook adapter also accepts typed session completions for an exact package/session binding. It validates schema and signature, derives replay identity from package, session and turn, rejects conflicts, and caps a binding at 16 authorized requests per minute. The synthetic end-to-end wire case passed. The source route is a local fixture and has no public app activation path in this batch.

Test order remains the actual HA wake, then one other session through the verified path, then direct webhook wake. The smallest bearer canary prerequisite is a dedicated Radius connection that can authenticate using the scoped token and actually offers MCP Events. Verify its canonical resource and obtain the exact destination ChatGPT supplies in events/subscribe before permitting a callback. Radius does not need to invent or preconfigure a callback at the consumer. No verified live event connection is available yet. [OpenAI event subscription contract](https://developers.openai.com/plugins/build/mcp-events#create-a-subscription)

Backlog: consider the cached Caut collector from dotlayers.py PR 14 after provenance and release review. Use the official usage reading and confirmed freshness for allowance decisions. Local changes only. No commit, push or live configuration in this batch.

Structured app options checkpoint: credentials, bearer_grants, oauth_grants and inputs are available through Supervisor's YAML editor. Use one inline credential or a private filename under /data. Legacy options and files remain available. The package checks exercise structured input validation and reference handling. The disposable amd64 app smoke verified a file-backed and an inline bearer, scoped discovery and safe default behavior. The 40-test regression suite includes OAuth event grants. The current supported structured input is one homeassistant-event instance. Supervisor UI behavior and a live HA-to-Radius event test remain unverified. Examples are in ha-addon/DOCS.md. Local changes only.

Repository 0.1.5 verification: 40 offline regression tests and the app package validator passed. The linux/arm64 repository image built and passed the network-disabled repository smoke on Python 3.14.11. The smoke checked default-off startup, AuthPlane metadata and JWKS, generated secret persistence, scoped discovery with inline and file-backed Bearer tokens, and rejection of incomplete OAuth configuration. Giebelrain installation, private tunnel discovery and a Radius wake remain separate tests.

Repository 0.1.6 verification: amd64 and ARM64 repository images built with the checksum-pinned OpenAI v0.0.23 runtime and upstream notices. The network-disabled ARM64 smoke passed default startup, actual AuthPlane YAML account creation and reuse, changed-password login with the old password rejected, disabled-account rejection, scoped Bearer discovery, and invalid OAuth configuration rejection. The regular regression suite and App package checks passed. The App Documentation tab covers migration to Event input modules, the Supervisor DNS WebSocket default, and opt-in private AuthPlane administration on port 9001. Installation and UI rendering on Giebelrain, live discovery, and event listening are still separate checks.

### 0.1.9 private AuthPlane introspection-client bootstrap

The installed 0.1.9 App reports a missing `introspection_client_id`. Its confidential introspection identity is separate from the ChatGPT OAuth client. The Relay sends HTTP Basic credentials to AuthPlane's private introspection endpoint. AuthPlane requires a confidential caller that is authorized for the exact resource. See the [AuthPlane Admin API guide](https://docs.authplane.ai/guides/admin-api/) and [runtime client binding guide](https://docs.authplane.ai/guides/runtime-client-binding/); the pinned [v0.2.4 release](https://github.com/AuthPlane/authserver/releases/tag/v0.2.4) is the binary in the App image.

Do not use `auth_mode: disabled` for this bootstrap while managed `oauth_users` exist. The 0.1.9 options validator rejects a nonempty `oauth_users` list in any non-OAuth mode. Removing that list lets startup proceed, but `sync_users` then disables the previously managed accounts and revokes their tokens; restoring the same user YAML and password re-enables the existing subject but requires a fresh sign-in. The AuthPlane database and signing key are reused on restart as long as their `/data` files are retained.

The source-checked bootstrap keeps `auth_mode: oauth`, `authplane: true`, and all current OAuth users and grants unchanged. Temporarily set `edge_oauth`, `edge_mcp`, `authplane_admin_ui`, `tunnel`, and the HA input to off. Supply temporary non-secret placeholder values for both introspection fields so the Relay can start; startup checks their format but does not introspect a token. With all edges and tunnel off, AuthPlane public and admin listeners and the Relay listener remain on container loopback. Keep the ChatGPT client disconnected during this provisioning step.

The bundled AuthPlane CLI was inspected from the 0.2.4 binary inside the local App image. Its release-specific syntax is `resource list --json`, `client create` with singular `--scope`, and `resource runtime-client add`; `client create` has no `--json` flag. The App resolves the effective admin API key in this order: a structured `credentials` entry, the top-level `authplane_admin_key` value, `/config/authplane-admin-key`, `/data/authplane-admin-key`, then the generated `/config/authplane-generated/authplane-admin-key`. Do not assume the generated key file is active when a higher-priority source is configured. The session secret follows the same resolution rule. Set the effective key as `AUTHPLANE_ADMIN_API_KEY` in the CLI process environment, never as an argument, and keep shell tracing off. The CLI must use the same provider environment and state path as the running AuthPlane. In the verified default setup this includes `AUTHPLANE_ADMIN_ADDRESS=127.0.0.1:9001`, the configured issuer, session secret, SQLite path, signing-key path, RS256, and `AUTHPLANE_DCR_MODE=admin_only` plus disabled CIMD/token-exchange/XAA settings. The App constructs these values in `ha-addon/run.py`. Its config resolver checks `/config/authplane.yaml` before `/data/authplane.yaml`; when present, pass that exact resolved path with the CLI `--config` option. A two-variable-only environment containing just the admin address and API key was tried and failed in the local fixture; use the complete provider environment above. The custom-YAML CLI path has not been exercised. These command forms are verified, but are not a standalone copy/paste setup for constructing that environment:

```text
/opt/authplane/authserver [--config <resolved-config-path>] admin resource list --json
/opt/authplane/authserver [--config <resolved-config-path>] admin client create --name event-relay-introspection --grant-types client_credentials --auth-method client_secret_basic --scope relay:events
/opt/authplane/authserver [--config <resolved-config-path>] admin resource runtime-client add --slug <actual-resource-slug> --client-id <returned-client-id>
```

`<resolved-config-path>` means `/config/authplane.yaml` when that regular file exists, otherwise `/data/authplane.yaml` when present; omit the global `--config` option when neither exists. Match the actual resource URI to the resource slug shown by the first command; do not infer the slug from the URL. The client-create response includes a one-time `client_secret` on stdout (verified in the pinned binary). Set `umask 077` and disable shell tracing before creating capture files. Capture stdout and stderr separately to new mode-0600 files under `/config`; do not leave stderr attached to the terminal. Parse stdout only after exit status 0, and never print either stream or a credential. On failure, report only the exit code. The owner may inspect both protected files locally, then must delete both; do not include them in a backup. Create `/config/introspection-client-id` and `/config/introspection-client-secret` with mode 0600 and ownership readable by the Relay runtime user, then delete both temporary capture files. Clear placeholder UI values and restart; Relay falls back to those two files. If using structured `credentials` entries for either field, set `file` to the bare filename `introspection-client-id` or `introspection-client-secret` respectively; the file itself lives in `/config`. A selected structured entry takes precedence over the top-level value and fallback file. Otherwise remove the structured entry and leave the corresponding top-level masked field empty. The CLI talks to the private loopback admin service, so the admin UI option remains off and no port or proxy route is needed. A complete operator command that constructs the exact runtime environment and applies this capture procedure has not yet been verified on Giebelrain; do not use a two-variable-only shortcut.

Local verification on 2026-12-17 used an offline-built `linux/amd64` App image (`event-relay-ha-local:0.1.9-smoke`, image config ID `sha256:db5995facccab638e1629b0f5f7caf05b08793c36535741da4f3e55e8172eaca`, 2,630,216,709 bytes). The full `ha-addon/smoke.py` run exited 0 in a disposable `--network none` container with no published ports, read-only root filesystem, and only temporary `/data` and `/config`. It passed default-deny startup and closed optional listeners; bundled AuthPlane metadata/JWKS and key persistence; issuer-key checks; user YAML provisioning/restart/password rotation/disable; scoped bearer grants; incomplete OAuth rejection; and the packaged AuthPlane 0.2.4 CLI creating a synthetic confidential client and binding the CLI-returned client ID to the resource selected by exact URI-to-slug match. The smoke uses the same effective credential resolver and full provider environment as `run.py`, invokes `/opt/authplane/authserver` as UID/GID 1000, parses the returned client ID and one-time secret only from stdout, and asserts that secret is absent from stderr. It verifies the bound ID through the loopback Admin API without printing credentials. On the next app restart, the same managed user still authenticated and the public JWKS remained unchanged. No raw CLI output is included in failures. The Docker `--rm` container left no matching test container; its state was tmpfs only.

Reproduce the smoke against the retained local image (the bind mount supplies the checked-in current smoke file):

```powershell
$smoke = (Resolve-Path ha-addon/smoke.py).Path
docker --context desktop-linux run --rm --pull=never --network none --read-only `
  --cap-drop ALL --cap-add CHOWN --cap-add SETUID --cap-add SETGID `
  --cap-add KILL --cap-add DAC_READ_SEARCH --security-opt no-new-privileges `
  --tmpfs /tmp:rw,nosuid,nodev,size=16m,mode=1777 `
  --tmpfs /data:rw,nosuid,nodev,size=16m,mode=1777 `
  --tmpfs /config:rw,nosuid,nodev,size=16m,mode=1777 `
  --mount "type=bind,source=$smoke,target=/smoke.py,readonly" `
  --entrypoint /usr/bin/timeout event-relay-ha-local:0.1.9-smoke 90s python /smoke.py
if ($LASTEXITCODE -ne 0) { throw 'Synthetic App smoke failed' }
```

This verifies the packaged CLI create/bind path and the app's local startup, but not writing the returned credentials into HA's persistent `/config`, restarting with those files, or using that newly created client for a real introspection request. The CLI create response exposes the one-time secret on stdout in the pinned binary; capture stdout and stderr separately into protected temporary storage and never display either stream. A separate earlier local synthetic AuthPlane-to-Relay HTTP fixture did verify an authenticated MCP request with active HTTPS introspection. Neither local result verifies Giebelrain Supervisor, the actual installed app, an external HTTPS issuer path, browser OAuth, ChatGPT MCP connection, a tunnel, or a Radius event. A scoped Docker approval was required after the default engine pipe access was denied; no Docker permissions or host settings were changed. Home Assistant read-only status showed the Advanced SSH & Web Terminal App installed and running, but this session still has no command channel into it and its ability to run `docker exec` is unverified.

After the owner performs the private bootstrap, verify 0.1.9 startup and active local introspection first. Only then enable the existing issuer proxy routes for public HTTPS discovery. Keep the tunnel, direct MCP edge, and HA event input off through discovery. Do not subscribe to or send an event until discovery and authenticated MCP both succeed. Remaining gates are the protected-file capture on Giebelrain, startup with those files, active introspection in the installed app, observed ChatGPT OAuth/discovery/authenticated MCP, then a separately approved one-event synthetic wake and cleanup.

### 0.1.9 ARM64 package and smoke candidate

The private ARM64 source bundle prepared for local import is `../../outputs/event-relay-ha-aarch64-0.1.9-candidate.zip` (SHA-256 `3124b8400b0ee3253831c674b4c63405f64b08417b86af3a6f56c7b73b9e2088`). It contains one `event_relay/` app folder and no credentials. This is a test candidate, not a release or evidence of a Supervisor install. Its staged ARM64 runtime inputs are the pinned AuthPlane 0.2.4 and tunnel-client v0.0.23 artifacts and hash-locked Python wheels; the exporter verifies the publisher checksum inputs, archive hashes and ARM64 binary headers before creating it.

For a manual Home Assistant OS test, first verify the ZIP hash against the sidecar file and confirm `local_apps/event_relay` does not already exist. If it exists, stop and ask the owner; do not merge, overwrite, or remove it. Only then extract the enclosing `event_relay` folder directly under `local_apps`, so `local_apps/event_relay/config.yaml` and `local_apps/event_relay/Dockerfile` exist. Record that this test created that directory. Do not put this package in the App data/config folder (`app_configs` or legacy `addon_configs`). In HA, open Settings → Apps → Install app, refresh/check for updates, choose Local apps → Event Relay, and install. Supervisor's official [first app guide](https://developers.home-assistant.io/docs/apps/first-app/) describes the `local_apps` import and install path. If the existing repository-sourced 0.1.9 app causes a duplicate/conflict or ambiguous selection, stop and do not uninstall or overwrite it; ask the owner to choose the candidate installation path first. Leave all settings at defaults. For rollback, stop and uninstall only the newly installed Local apps candidate, then remove `local_apps/event_relay` only if this test created it; keep all App data/configuration directories and backups intact unless the owner separately requests data deletion. No import/install/rollback on Giebelrain was performed by this session.

On 2026-12-17, the candidate built locally as `linux/arm64` using the already cached pinned base image and staged inputs, with `--network none --pull=false`. The image tag is `event-relay-ha-local:0.1.9-arm64-smoke`. BuildKit reported the OCI platform manifest digest `sha256:4f3ec624dbf4ba7abef41381e2ff518748ea3b782db8753338f0b8be53ebc570`, image config digest `sha256:98efd2d07a1bfad4a4562cf35bcc39fe91d3726cba25edaa8a2ff99ce2c0fbe4`, and top-level manifest-list digest `sha256:390bdfecd8dea3970f6644669b9d50588a4d5cbaae12e7bd07e6a2d6d97a554d`. The local image inspection showed `linux/arm64` and 2,627,021,439 bytes. A disposable `--platform linux/arm64 --network none --read-only --rm` run of the existing `ha-addon/smoke.py` exited 0. The smoke script SHA-256 was `88bb01bc129646a764d4e4961fa968e94490178faadda19c20e27edaa8637f08`. It passed default-deny startup, bundled AuthPlane metadata/JWKS and key persistence, authenticated MCP, confidential CLI client create/resource binding, signing-key checks, YAML user creation/rotation/disable, scoped Bearer, and invalid OAuth rejection. All `/data` and `/config` state was temporary tmpfs, no ports were published, and the container was automatically removed. The run is a container smoke under the local Docker engine; it does not prove a native Giebelrain/HAOS ARM64 build or Supervisor installation.

To reproduce the isolated ARM64 smoke from the repository root after building the candidate image:

```powershell
$smoke = (Resolve-Path ha-addon/smoke.py).Path
docker --context desktop-linux run --rm --pull=never --platform linux/arm64 --network none --read-only `
  --cap-drop ALL --cap-add CHOWN --cap-add SETUID --cap-add SETGID `
  --cap-add KILL --cap-add DAC_READ_SEARCH --security-opt no-new-privileges `
  --tmpfs /tmp:rw,nosuid,nodev,size=16m,mode=1777 `
  --tmpfs /data:rw,nosuid,nodev,size=16m,mode=1777 `
  --tmpfs /config:rw,nosuid,nodev,size=16m,mode=1777 `
  --mount "type=bind,source=$smoke,target=/smoke.py,readonly" `
  --entrypoint /usr/bin/timeout event-relay-ha-local:0.1.9-arm64-smoke 180s python /smoke.py
if ($LASTEXITCODE -ne 0) { throw 'Synthetic ARM64 App smoke failed' }
```

This ARM64 result is separate from the `linux/amd64` CLI/bootstrap evidence above. Neither test verifies the owner-created credentials in persistent App configuration, active introspection in the installed 0.1.9 ARM64 app, a native Supervisor build, external issuer/proxy TLS, ChatGPT OAuth/discovery, the tunnel, or a Radius callback/event. Keep event listening, tunnel and direct MCP off until authenticated discovery is verified.

### 0.1.10 ARM64 AuthPlane bootstrap release candidate

The 0.1.10 candidate leaves both introspection fields blank when using the bundled AuthPlane and default configuration. Relay creates its confidential client with `client_credentials`, `client_secret_basic` and `relay:events`, locates the configured resource by exact canonical URI, checks the returned ID and one-time secret using delimiter-bounded parsing, and saves the private pair in `/config/authplane-generated/introspection-client.json`. Before binding it verifies the client's exact grant, authentication method, scope and active status through AuthPlane's loopback Admin API. These response fields are documented by the pinned [AuthPlane v0.2.4 client view](https://github.com/AuthPlane/authserver/blob/v0.2.4/docs/reference/http-api.md#clientview).

The generated record carries `binding_state: pending` until the exact resource binding is verified, then is atomically updated to `active`. A restart can finish an interrupted `pending` setup. If an `active` client's binding has been removed, startup fails and does not restore that authorization. A custom `/config/authplane.yaml` requires both explicit credential values/files before Relay considers any generated record. Existing manual clients with no saved private record are not adopted automatically; supply both credentials or remove/review the orphan using the private AuthPlane administration path.

The repository version is `0.1.10`. On 2026-12-17 the ARM64 candidate image built from `ha-addon/` with the pinned Python base, `--pull=false`, and cached AuthPlane, tunnel-client and hash-locked dependency layers. BuildKit produced platform manifest `sha256:6180f6af558eb1e53e049205f56847a1ccd60d21d42e922e4172fbd871d13c5e`, image config `sha256:0fef20a3985d86a6d6d9474020469a271330e7af81aa89ed24069a76da4728f4`, and manifest-list digest `sha256:af04877bda4905bb7353d05dd114a4ca72781ef09e6cb7385f4fc3e2ba147329`. Local image inspection reported `linux/arm64`, 361,936,480 bytes. The base platform and dependency install steps were cached; no image pull was requested.

The exact isolated smoke command was:

```powershell
$smoke = (Resolve-Path ha-addon/smoke.py).Path
docker --context desktop-linux run --rm --pull=never --platform linux/arm64 --network none --read-only `
  --cap-drop ALL --cap-add CHOWN --cap-add SETUID --cap-add SETGID `
  --cap-add KILL --cap-add DAC_READ_SEARCH --security-opt no-new-privileges `
  --tmpfs /tmp:rw,nosuid,nodev,size=16m,mode=1777 `
  --tmpfs /data:rw,nosuid,nodev,size=16m,mode=1777 `
  --tmpfs /config:rw,nosuid,nodev,size=16m,mode=1777 `
  --mount "type=bind,source=$smoke,target=/smoke.py,readonly" `
  --entrypoint /usr/bin/timeout event-relay-ha-local:0.1.10-arm64-smoke 180s python /smoke.py
if ($LASTEXITCODE -ne 0) { throw 'Synthetic ARM64 App smoke failed' }
```

Observed exit code 0. It passed default-deny startup and closed listeners; AuthPlane metadata/JWKS and key handling; OAuth grants; invalid/mismatched PEM rejection; CLI client creation and exact resource binding; AuthPlane client settings; secret-file mode; active synthetic introspection; and persistence across restart; managed user/password lifecycle; scoped inline and file Bearer grants; and invalid OAuth rejection. All container traffic was disabled, no host ports were published, root filesystem was read-only, and `/tmp`, `/data` and `/config` were temporary. The container used `--rm`; a follow-up `docker ps -a` filtered to this exact image returned no containers. Smoke-script SHA-256: `8cad16db73cfa9976e748418c8207a27790fa5192e3b8b46c8d8039a2725266c`.

Offline verification also passed on Python 3.13.14: `check.py` 49/49, `py_compile` for `ha-addon/run.py` and `ha-addon/smoke.py`, the offline App package validator, and `git diff --check`. The independent read-only review confirmed the earlier startup/bootstrap corrections. This proves the pinned ARM64 container build and local synthetic AuthPlane startup path, not a native Supervisor build/install, Giebelrain operation, public issuer metadata, browser OAuth, ChatGPT discovery, tunnel operation, HA event subscription or Radius wake. Keep the HA event input, tunnel and direct MCP off until authenticated discovery is verified. The release diff remains local on `relay-app-test`; final independent release review and local commit are pending. No push or live HA change was made.

### 0.1.11 integrated HA event and callback candidate

The 0.1.11 candidate includes the HA WebSocket event source, one-or-more approved callback URL patterns, authenticated MCP discovery and event operations, and YAML-managed public AuthPlane clients. HA listening and all external-facing switches remain off by default. In `inputs[].callback_urls`, use up to 16 total entries together with the deprecated exact `callback_url`: each entry is one exact HTTPS URL or a path prefix ending in `/*`. Wildcards are limited to canonical path prefixes on an exact host; host wildcards, encoded or ambiguous path segments, non-HTTPS URLs, non-443 ports and redirects are rejected. A wildcard requires a nonempty child path. The exact legacy `callback_url` remains available to authenticated MCP subscriptions even when HA event listening is disabled. `ha-addon/DOCS.md` has multiple-entry examples and upgrade guidance.

The App now packages `authplane_clients.py` in the normal Supervisor build, the full-image variants and the ARM64 export path. The reconciler creates and tracks public authorization-code clients by stable YAML name; it fixes S256/`relay:events`, checks ownership and exact redirects, supports update, suspend/reactivate and explicit non-forced removal, and preserves omitted or unmanaged clients. Pending creation recovery uses a private random marker and compares the recorded redirect list before it can record ownership. No client secret is generated for a public client. The private AuthPlane CLI/introspection identity remains distinct.

The source deduplication ledger and each subscription's delivery receipts now retain bounded rolling windows of 128 identifiers. Source and callback delivery continue beyond those limits; a replay older than its retained window can be delivered again, so consumers should deduplicate by stable `eventId`. When a callback send fails, the HA feed keeps only one frame and retries it before reading more. An MQTT sink or acknowledgement failure closes the transport without acknowledging, allowing QoS redelivery instead of retrying an already-dequeued frame.

Local verification on 2026-12-17:

- `.venv/Scripts/python.exe check.py`: **67 tests passed** on Python 3.13.14. The regression tests cover a second SQLite writer during dedup-window eviction, MQTT delivery/ack failure closure, and continuing callback delivery after 128 receipts.
- `ha-addon/validate-package.py`: passed Supervisor-shaped defaults/options, translations and staged artifact/source checks.
- `python -m compileall -q event_relay ha-addon/run.py ha-addon/authplane_clients.py ha-addon/smoke.py`: passed.
- The ARM64 App image was rebuilt from `ha-addon/` as `event-relay-ha-local:0.1.11-arm64-smoke` after the regression fixes. BuildKit reported manifest-list digest `sha256:c799421c979ac5811232857eb7e20670ce38d12171288c2d2dee04a290ded815` and config digest `sha256:3c5a59142101f443f7eb205b600fb8d77feae3904c6ca507035341672d919739`; the local image inspection reported ID `sha256:c799421c979ac5811232857eb7e20670ce38d12171288c2d2dee04a290ded815`, platform `linux/arm64`, size 361,966,423 bytes. The base and verified dependency layers were cached; no image pull was requested.
- `ha-addon/smoke.py` passed with exit 0 in a disposable ARM64 container using `--network none`, no host ports, a read-only root filesystem and temporary `/tmp`, `/data` and `/config`. It confirmed fail-closed defaults; AuthPlane metadata/JWKS and key handling; active synthetic introspection; exact resource binding; AuthPlane user lifecycle; managed public client create, redirect update, suspend/reactivate and non-forced removal; scoped Bearer startup; and invalid OAuth rejection. All generated credentials and state were synthetic and disappeared with the temporary container. Smoke script SHA-256: `c1b51a927b34ef4c537129775308178ee2aee9e2a0e013527a1c7de0d3efd84d`.
- `ha-addon/smoke-supervisor-options.py` passed in the same no-network ARM64 image. It verified a root-only `/data/options.json`, unprivileged Relay UID/GID, and default MCP denial. `/data` remained traversable for private runtime-owned subfolders. Script SHA-256: `ab3683f6bfa9c5d72b812dd42d450da0f30a54dd252aeef0415ea607332f5097`.
- `ha-addon/smoke-ha-event.py` passed in the same no-network ARM64 image. It runs the packaged `run.py` entry point with synthetic HA WebSocket and callback transport injection, authenticates MCP, subscribes through a wildcard callback URL and the legacy exact URL, checks the signed challenge and event payload, redaction and correlation, removes both subscriptions, then verifies post-unsubscribe silence. The fixture makes no external connection; it does not exercise public DNS or a real TLS callback. Script SHA-256: `4ec330ea9d1d0ec6de488f7ed01c28d4318306f453150cb1266cd18a5de6c845`.
- A filtered post-run container check found no leftover container.

The packaged smoke results above were rerun against the rebuilt image after the bounded deduplication and MQTT acknowledgement fixes. The Home Assistant source and callback remain disabled by default; the fixture injected only synthetic peers. No Supervisor installation, live Home Assistant event, public issuer, ChatGPT OAuth/discovery, real tunnel, callback or Radius wake was exercised.

Reproduce the final image and smoke from the repository root:

```powershell
docker --context desktop-linux buildx build --pull=false --platform linux/arm64 --load `
  --tag event-relay-ha-local:0.1.11-arm64-smoke --file ha-addon/Dockerfile ha-addon
$smoke = (Resolve-Path ha-addon/smoke.py).Path
docker --context desktop-linux run --rm --pull=never --platform linux/arm64 --network none --read-only `
  --cap-drop ALL --cap-add CHOWN --cap-add SETUID --cap-add SETGID `
  --cap-add KILL --cap-add DAC_READ_SEARCH --security-opt no-new-privileges `
  --tmpfs /tmp:rw,nosuid,nodev,size=16m,mode=1777 `
  --tmpfs /data:rw,nosuid,nodev,size=16m,mode=1777 `
  --tmpfs /config:rw,nosuid,nodev,size=16m,mode=1777 `
  --mount "type=bind,source=$smoke,target=/smoke.py,readonly" `
  --entrypoint /usr/bin/timeout event-relay-ha-local:0.1.11-arm64-smoke 180s python /smoke.py
if ($LASTEXITCODE -ne 0) { throw 'Synthetic ARM64 App smoke failed' }
$supervisorSmoke = (Resolve-Path ha-addon/smoke-supervisor-options.py).Path
docker --context desktop-linux run --rm --pull=never --platform linux/arm64 --network none --read-only `
  --cap-drop ALL --cap-add CHOWN --cap-add SETUID --cap-add SETGID `
  --cap-add KILL --cap-add DAC_READ_SEARCH --security-opt no-new-privileges `
  --tmpfs /tmp:rw,nosuid,nodev,size=16m,mode=1777 `
  --tmpfs /data:rw,nosuid,nodev,size=16m,mode=1777 `
  --tmpfs /config:rw,nosuid,nodev,size=16m,mode=1777 `
  --mount "type=bind,source=$supervisorSmoke,target=/smoke-supervisor-options.py,readonly" `
  --entrypoint python event-relay-ha-local:0.1.11-arm64-smoke /smoke-supervisor-options.py
if ($LASTEXITCODE -ne 0) { throw 'Supervisor-options smoke failed' }
$haSmoke = (Resolve-Path ha-addon/smoke-ha-event.py).Path
docker --context desktop-linux run --rm --pull=never --platform linux/arm64 --network none --read-only `
  --cap-drop ALL --cap-add CHOWN --cap-add SETUID --cap-add SETGID `
  --cap-add KILL --cap-add DAC_READ_SEARCH --security-opt no-new-privileges `
  --tmpfs /tmp:rw,nosuid,nodev,size=16m,mode=1777 `
  --tmpfs /data:rw,nosuid,nodev,size=16m,mode=1777 `
  --tmpfs /config:rw,nosuid,nodev,size=16m,mode=1777 `
  --mount "type=bind,source=$haSmoke,target=/smoke-ha-event.py,readonly" `
  --entrypoint python event-relay-ha-local:0.1.11-arm64-smoke /smoke-ha-event.py
if ($LASTEXITCODE -ne 0) { throw 'Packaged HA event smoke failed' }
```

This verifies the packaged ARM64 container and synthetic components. It does not verify a native Supervisor installation, live HA WebSocket, public issuer, ChatGPT login/discovery, a real tunnel, callback delivery or Radius wake. Leave HA listening off until authenticated discovery is confirmed.

### 0.1.12 request metadata and callback diagnostics

The 0.1.12 candidate accepts the bounded MCP `params._meta` object and removes it before operation-specific argument checks. The values do not influence authentication, scopes or tool behavior. At Debug level, `tools/call` logs a sanitized, self-reported `openai/userAgent` hint; initialize may log sanitized client name/version. Subject, session and location hints are deliberately omitted. The hint is not authenticated and must not be used for access control or as a durable identity. MCP rejections log method, code and internal reason at Debug. A missing callback allowlist is also noted at Debug during startup.

When a callback destination fails the allowlist, a Warning now reports its HTTPS origin and a candidate exact-host path wildcard. It omits the final path segment and all query data; this is diagnostic guidance to review, not an automatic policy change. A prefix wildcard such as `https://receiver.example.invalid/mcp-events/*` matches child paths such as `/mcp-events/callback-123` while the host remains exact. It does not match the bare `/mcp-events` path. If the callback is under that stable base, add it to `inputs[].callback_urls`; the input can remain disabled. The HA source token is only needed when the HA WebSocket source itself is enabled.

Local verification on 2026-12-17:

- `.venv/Scripts/python.exe check.py`: **70 tests passed** on Python 3.13.14, including metadata acceptance/limits, sanitized client-hint logging, and callback origin/prefix redaction.
- `ha-addon/validate-package.py`: passed Supervisor-shaped options, translations, and staged source/artifact checks.
- `python -m compileall -q event_relay ha-addon/run.py ha-addon/authplane_clients.py ha-addon/smoke.py ha-addon/smoke-ha-event.py ha-addon/smoke-supervisor-options.py` and `git diff --check`: passed.
- The ARM64 `0.1.12` image built from cached, digest-pinned inputs with no pull. BuildKit manifest-list digest and Docker local image ID: `sha256:1d4d8d34d527360069dc75a5d3856ac251d4e82f99707b5a4729083c8ef8ec88`; config digest: `sha256:74b8df0096d6f46b30db5265e523b0e35431077215fa4c96b2cd5b6e3392b051`; platform `linux/arm64`; size 361,971,517 bytes.
- The packaged `smoke.py` OAuth/AuthPlane test passed in a disposable ARM64 container with `--network none`, no host ports, a read-only root, and temporary `/tmp`, `/data` and `/config`. It confirmed the new Debug startup note and all prior synthetic AuthPlane, client, user, Bearer and fail-closed cases.
- The packaged `smoke-ha-event.py` passed in the same isolated image: authenticated MCP, a synthetic HA source event, signed callback delivery, unsubscribe and post-unsubscribe silence. The image was built from the App package; the callback transport was injected by the synthetic fixture, not a public connection.
- Both smoke containers used `--rm`; the filtered post-run check found none remaining.

Reproduce from the repository root:

```powershell
docker --context desktop-linux buildx build --pull=false --platform linux/arm64 --load `
  --tag event-relay-ha-local:0.1.12-arm64-smoke --file ha-addon/Dockerfile ha-addon
$smoke = (Resolve-Path ha-addon/smoke.py).Path
docker --context desktop-linux run --rm --pull=never --platform linux/arm64 --network none --read-only `
  --cap-drop ALL --cap-add CHOWN --cap-add SETUID --cap-add SETGID `
  --cap-add KILL --cap-add DAC_READ_SEARCH --security-opt no-new-privileges `
  --tmpfs /tmp:rw,nosuid,nodev,size=16m,mode=1777 `
  --tmpfs /data:rw,nosuid,nodev,size=16m,mode=1777 `
  --tmpfs /config:rw,nosuid,nodev,size=16m,mode=1777 `
  --mount "type=bind,source=$smoke,target=/smoke.py,readonly" `
  --entrypoint /usr/bin/timeout event-relay-ha-local:0.1.12-arm64-smoke 180s python /smoke.py
$haSmoke = (Resolve-Path ha-addon/smoke-ha-event.py).Path
docker --context desktop-linux run --rm --pull=never --platform linux/arm64 --network none --read-only `
  --cap-drop ALL --cap-add CHOWN --cap-add SETUID --cap-add SETGID `
  --cap-add KILL --cap-add DAC_READ_SEARCH --security-opt no-new-privileges `
  --tmpfs /tmp:rw,nosuid,nodev,size=16m,mode=1777 `
  --tmpfs /data:rw,nosuid,nodev,size=16m,mode=1777 `
  --tmpfs /config:rw,nosuid,nodev,size=16m,mode=1777 `
  --mount "type=bind,source=$haSmoke,target=/smoke-ha-event.py,readonly" `
  --entrypoint python event-relay-ha-local:0.1.12-arm64-smoke /smoke-ha-event.py
```

These are synthetic local container checks. They do not prove live ChatGPT tool calls, remote event subscriptions, a live HA WebSocket, public callback delivery, or a Radius wake. The 0.1.11 release remains on `relay-app-test`; 0.1.12 is the next test-branch candidate. `main` was not changed.

### Post-allowlist MCP subscription diagnostics (local candidate)

The OpenAI MCP Events contract requires `events/list`, `events/subscribe` and `events/unsubscribe` on the authenticated endpoint, a `whsec_` secret decoding to 24–64 bytes, and a signed one-use challenge that receives a 2xx response echoing the challenge before the subscription is stored. The Relay implements that flow and returns `id`, finite `refreshBefore`, `cursor: null` and `truncated: false`. Its local 300-second expiry cap is an allowed finite grant. The URL allowlist retains exact-host, canonical-path and public-address/TLS checks; redirects and private destinations remain blocked. See [OpenAI MCP Events](https://developers.openai.com/plugins/build/mcp-events).

The sanitized callback-origin hint from the owner’s live report identified `https://connectors.api.openai.com/webhook/mcp-events/*`. A focused local test now confirms that this exact-host prefix matches a child callback path, including a per-subscription query, and rejects the bare directory path. It makes no DNS or network request. This supports the conclusion that the prefix entry is syntactically capable of allowing the reported callback shape; it does not prove that the live URL was identical, that the running app loaded the setting, or that callback verification succeeded. The prefix is not enabled by default and is not added automatically.

The reported first attempt failed with `callback_not_allowlisted`. After the prefix was added and the app restarted, the retry produced a generic ChatGPT task-service error without another allowlist rejection. A later sanitized observation returned `-32603` after roughly two minutes; the only fresh Relay log was an initialize client hint. Version 0.1.12 did not log successful method receipt/completion, so this evidence cannot establish whether `tools/list`, `events/list` or `events/subscribe` reached Relay after initialize. The absence of a task entry is not enough to distinguish a request the platform never sent from a later protocol, grant, callback, or timeout failure. No live subscription was saved; no HA event was enabled or fired. **Root cause remains unconfirmed.**

The local candidate adds bounded, secret-free diagnostics at the HTTP/MCP boundary: received method, JSON/SSE Accept booleans, protocol-version header bucket (`missing`, supported version, or `other`), successful HTTP status and elapsed time. It logs the sanitized, self-reported `openai/userAgent` for event methods too, for one-time Debug troubleshooting only; it is not stored, verified or used for authorization. Callback challenge failures now distinguish DNS timeout/failure/address rejection, TCP connect failure, TLS certificate or handshake failure, redirect, HTTP status class, malformed echo and challenge mismatch. It never logs the callback ID/path, query, signing secret, challenge, response body, raw exception text or Authorization header. Standard MCP errors remain categorized (`timeout` or `challenge_failed`). The implementation still fails closed and uses the existing callback policy.

The follow-up Debug pass adds an `[MCP] incoming HTTP request` line as soon as a syntactically valid HTTP request is parsed, before routing or authentication; parser failures get a fixed `request_parse` marker. It records only a known HTTP method or `OTHER` and a route bucket (`mcp`, `resource_metadata`, or `other`), so rejected authentication, unsupported methods and pre-MCP failures can be distinguished from requests that never reached this listener. MCP method names and client hints are reduced to known standard methods and fixed product labels. Incoming HA event frames are logged before matching, including frames encountered during subscribe/unsubscribe handshakes; malformed and oversized frames receive fixed stage markers. Filter results have a separate marker. Each MQTT message logs the bounded topic, byte count, retained/QoS flags and queue result; retained messages filtered before delivery receive their own marker. Accepted and duplicate-suppressed envelopes are marked `[Source]`. No event payload, arbitrary callback path/identifier, client metadata string or HTTP header is logged.

The app also starts the pinned AuthPlane and tunnel client at the nearest supported upstream log level. Their structured JSON records are selectively forwarded with `[AuthPlane]` and `[TunnelClient]` markers. Free-form helper message text and arbitrary string fields are omitted; Relay emits only a fixed message category, validated timestamp, known HTTP method, and bounded numeric status/duration fields. Malformed, unstructured, oversized, or invalid-number records are dropped without stopping the pipe-drain thread. Raw helper stderr is not exposed. AuthPlane's documented levels are debug/info/warn/error; tunnel-client's are debug/info/warn. The Error setting therefore cannot show tunnel-client warnings. This forwards activated levels and safe structured context, but not every upstream message's original text. Keep Debug temporary and review sanitized output before sharing.

Focused local validation on Python 3.13.14:

- `.venv/Scripts/python.exe check.py`: **79 tests passed** on Python 3.13.14, including parsed HTTP arrival before authentication, GET/unsupported-route visibility, helper-log redaction, HA/MQTT event arrival metadata, the exact observed callback prefix, and TLS-verification error categorization.
- `python -m compileall -q event_relay ha-addon/run.py ha-addon/edge.py ha-addon/relay-src tests`: passed. `git diff --check`: passed. Runtime module copies under `ha-addon/relay-src/` match their `event_relay/` sources by SHA-256.
- The tests use synthetic callback data and an injected recording transport. They do not test OpenAI’s live callback, public DNS/TLS, or a live ChatGPT subscription.
- At the time of the initial diagnostic, the source change was local and uncommitted on `relay-app-test`; no app was restarted, built, pushed, or changed in HA as part of that diagnostic pass.

For the next owner-run attempt, temporarily set the App log level to **Debug** and leave HA event listening off. Refresh tools/events, then make one subscription attempt. Share only the method receipt/completion entries and any sanitized reason field. Interpret the last entries as follows: no `events/subscribe` receipt means Relay did not dispatch that method; check for an earlier HTTP-stage rejection such as authentication, content type or request size. A subscribe rejection reason identifies parameter/scope/allowlist validation; a callback verification warning identifies DNS/TLS/connect/status/challenge stage; a stored-subscription line confirms the server-side subscription only. Confirm successful creation in ChatGPT separately, then restore **Info**. Do not copy callback URLs, task IDs, bearer/OAuth tokens, or signing secrets into logs or chat. Once OAuth-only subscription works, keep the same test order: enable the HA input, fire one allowed test event, verify one receipt, unsubscribe, and confirm silence. Do not claim a live wake until those separate checks pass.

Local implementation/docs touched after 0.1.12: `event_relay/callback_policy.py`, `event_relay/private_runtime.py`, `event_relay/mcp_test.py`, `event_relay/component_logs.py`, the synchronized runtime modules under `ha-addon/relay-src/`, `ha-addon/run.py`, `ha-addon/edge.py`, source adapters, focused tests and `ha-addon/DOCS.md`. Source-mirror hashes must match. The full App package validator could not run in the earlier environment because PyYAML was unavailable (`ModuleNotFoundError: yaml`); no package dependency was installed. Release review, ARM64 build and push remain separate steps.

### 0.2.0 ARM64 diagnostics candidate

The 0.2.0 test-branch release kept HA listening, AuthPlane, reverse-proxy routes, tunnel, and host port mappings off by default. It added Debug-only, payload-free request/event diagnostics and bounded forwarding of structured AuthPlane and tunnel-client logs. HTTP arrival and parse failures, MCP method receipt/completion/rejection stage, callback verification failure category, HA event receipt/filter outcome, and MQTT message queue/filter result have distinct fixed markers. Client hints are reduced to fixed product labels. No request body, event payload, authorization header, callback identifier/query/signing secret or raw helper message is logged. Helper severities and validated, bounded structured fields are prefixed `[AuthPlane]` or `[TunnelClient]`; unstructured and oversized helper records are omitted. Debug is temporary troubleshooting output; restore Info after a test.

Build the ARM64 App image from the same Dockerfile Supervisor uses. The exact pinned base and dependency/artifact layers were already cached; the build ran with `--pull=false` and did not download packages:

```powershell
Set-Location ha-addon
docker buildx build --platform linux/arm64 --pull=false --load `
  --tag event-relay-ha-local:0.2.0-arm64-smoke --file Dockerfile .
```

The final candidate image was `linux/arm64`, **362,425,995 bytes**. BuildKit manifest-list digest: `sha256:ec2119ff3925b9772595484f6993ede3333926b17d4561e0f0b0a16995ed17e3`; image config digest: `sha256:80c40ef8164364ec36eb256b6f3c10cfd6ccac60dcfdd72234b6acb15121c8bf`. These identify the local test build, not a published image.

The isolated regression profile passed **84/84 tests** on Python 3.14.10. The optional loopback TCP/TLS fixture passed **2/2** in the same no-network test image, including trusted CA/hostname validation, rejection checks, redirect and response bounds, and I/O deadlines. Its test now asserts the stable `tls_verification_failed` category exposed by Relay rather than a raw SSL library exception:

```powershell
Set-Location <repository-root>
docker compose -f compose.relay-test.yaml --profile synthetic run --build --rm --no-deps relay
docker compose -p event-relay-test -f compose.relay-test.yaml --profile synthetic run --rm --build --no-deps relay sh -ec 'command -v openssl; python --version; python -m unittest discover -s tests -p tcp_tls_fixture.py -v'
```

The full app smoke passed in the final ARM64 candidate: default-deny startup, AuthPlane key/JWKS behavior, signing-key checks, users and public OAuth client lifecycle, private introspection provisioning, Bearer grants, and fail-closed incomplete OAuth. It ran with `--network none`, read-only root, temporary `/data` and `/config`, no published ports, and `--rm`:

```powershell
Set-Location ha-addon
$smoke = (Resolve-Path 'smoke.py').Path
docker run --rm --pull=never --platform linux/arm64 --network none --read-only `
  --cap-drop ALL --cap-add CHOWN --cap-add SETUID --cap-add SETGID `
  --cap-add KILL --cap-add DAC_READ_SEARCH --security-opt no-new-privileges `
  --tmpfs /tmp:rw,nosuid,nodev,size=16m,mode=1777 `
  --tmpfs /data:rw,nosuid,nodev,size=16m,mode=1777 `
  --tmpfs /config:rw,nosuid,nodev,size=16m,mode=1777 `
  --mount "type=bind,source=$smoke,target=/smoke.py,readonly" `
  --entrypoint /usr/bin/timeout event-relay-ha-local:0.2.0-arm64-smoke 180s python /smoke.py
```

The separate packaged HA source smoke also passed with Debug enabled: synthetic HA WebSocket authentication, exact event subscription/filter, authenticated MCP discovery/subscription, signed callback challenge and delivery, unsubscribe, and post-unsubscribe silence. It uses only an in-process fake HA peer and a recording callback transport; there is no external connection:

```powershell
$smoke = (Resolve-Path 'smoke-ha-event.py').Path
docker run --rm --pull=never --platform linux/arm64 --network none --read-only `
  --cap-drop ALL --cap-add CHOWN --cap-add SETUID --cap-add SETGID `
  --cap-add KILL --cap-add DAC_READ_SEARCH --security-opt no-new-privileges `
  --tmpfs /tmp:rw,nosuid,nodev,size=16m,mode=1777 `
  --tmpfs /data:rw,nosuid,nodev,size=16m,mode=1777 `
  --tmpfs /config:rw,nosuid,nodev,size=16m,mode=1777 `
  --mount "type=bind,source=$smoke,target=/smoke-ha-event.py,readonly" `
  --entrypoint /usr/bin/timeout event-relay-ha-local:0.2.0-arm64-smoke 60s python /smoke-ha-event.py
```

Runtime sources under `event_relay/` and `ha-addon/relay-src/` match by SHA-256. The pinned tunnel-client binary's offline `run --help` confirms it supports the configured `--log.level` and `--log.format` flags; no tunnel process was started. The Supervisor App manifest version is 0.2.0 and keeps its existing field schema; no live Home Assistant instance or ChatGPT connection was changed or tested. The actual Supervisor install/update remains an owner-run step. `ha-addon/validate-package.py` is still not verified in this environment because its separate PyYAML development dependency is unavailable; the manifest's only change here is the version string, and the final App Dockerfile build and packaged smokes passed. Serena could not be connected through this session: no Serena MCP tool is registered, and its pinned package was not present in the offline `uvx` cache. The suggested remote development computer likewise has no remote-control tool exposed here; verification used the local isolated ARM64 Docker runtime instead.

### Callback DNS failure and safe dual-stack handling

On 2026-12-18, the owner reported that the installed 0.2.0 subscription attempt reached the signed callback challenge and failed in 357 ms with `dns_address_rejected`. The app's diagnostic did not include resolved addresses or address-family counts. A read-only check of the running Home Assistant app list showed the Relay and Technitium DNS apps started. Technitium's available logs contained no matching hostname entry in the queried four-hour range; this does not prove that no lookup happened because query logging may be disabled. Host `Resolve-DnsName` was denied and a public HTTPS DNS lookup was unavailable. No actual A/AAAA answer was verified, so it remains an inference—not a live finding—that an IPv6 answer could explain the failure.

Source review found that 0.2.0 used `getaddrinfo()` without constraining the address family, then rejected every IPv6 result and used an IPv4-only socket. Thus a public AAAA answer, alone or alongside public A records, would produce the generic rejection. The local candidate accepts public IPv4 and IPv6, still rejects the entire answer set if any address is non-global, multicast or IPv4-mapped IPv6, prefers IPv4 when both public families are present, dials only the selected checked numeric address, and retains the original hostname for normal TLS certificate verification. Redirects remain refused. Invalid resolver answer shapes have a separate redacted reason. This follows the official requirement to validate resolved addresses at connection time and to block private/local destinations; see [OpenAI MCP Events security requirements](https://developers.openai.com/plugins/build/mcp-events). It is not a relaxation of destination policy.

To disambiguate from the running container without disclosing addresses, a trusted operator can execute a one-shot diagnostic inside the Event Relay container that calls `socket.getaddrinfo("connectors.api.openai.com", 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)` and prints only counts of AF_INET answers, AF_INET6 answers, and invalid/non-global answers (using `ipaddress.ip_address(...).is_global`, excluding multicast and IPv4-mapped IPv6). Do not print or paste the returned addresses. A public IPv6 count would confirm that the old family check explains the observed rejection. If all answers are public IPv4, this particular explanation is not supported; compare only sanitized count/error categories from the resolver used inside the app container. No container shell was available to this session, so that observation remains outstanding.

The 0.2.1 patch removes `notice` from the App schema and runtime level map, defaults to standard `info`, and migrates only a previously saved exact `notice` value to `info` with a warning after logging is initialized for standalone use. Other unknown levels still fail validation. Supervisor validates saved App options before launching the container, so set **Log level** to **Info** before upgrading any HA installation that still saves **Notice**. Tunnel-client logging keeps its documented fixed component name and boolean `cgo_enabled`, and maps the documented control-plane DNS warning to a fixed `dns_diagnostic` category. The pinned upstream public docs do not define a complete stable schema for resolver details, address, reason, error, action or outcome fields; the patch deliberately drops them instead of forwarding arbitrary values. The exact runtime emission could not be checked because the v0.0.23 image was not cached and Docker access was unavailable.

The latest correction keeps callback delivery public-unicast-only, with no private-address override. Rejected DNS answer sets produce a Warning with a fixed reason and count. Debug reports only bounded counts by address family and public/local/blocked classification, never raw addresses or callback hosts. Scoped IPv6, IPv4-mapped IPv6, multicast and special-use ranges are also rejected. Synthetic tests exercise these boundaries in both the resolver policy and sender before any socket is opened. The feature follows the official requirement to block private/local/non-public addresses for verification and delivery; see [OpenAI MCP Events](https://developers.openai.com/plugins/build/mcp-events). No real DNS result was available in this session.

### 0.2.1 patch release

The 0.2.1 patch carries the reviewed dual-stack callback DNS handling and redacted DNS diagnostics, standard log-level cleanup, and bounded TunnelClient/AuthPlane log forwarding described above. Callback targets remain public-unicast-only: private or otherwise non-global DNS answers are rejected, with a Warning reason and count; Debug reports only family and address-class counts. The App manifest version is 0.2.1; the 0.2.0 smoke commands above are historical evidence for the prior package, not a build verification of 0.2.1.

Local verification before release: `python check.py` passed **95 tests** on available **Python 3.15.0b3**; `python -m compileall -q event_relay ha-addon/run.py ha-addon/relay-src tests` and `git diff --check` passed; all four changed runtime modules match their `ha-addon/relay-src/` copies by SHA-256. `ha-addon/validate-package.py` could not run because PyYAML is unavailable. The optional TLS/TCP fixture could not run on this Windows host: socket creation was denied (`WinError 10013`) and OpenSSL was absent. No 0.2.1 Docker/App image build, ARM64 build, live DNS query, HA restart, or live callback test was run. Supervisor will build 0.2.1 from the branch after the owner updates the App repository; verify the installed version and use the test steps above before enabling HA event listening.
