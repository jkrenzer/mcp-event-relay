# Synthetic event relay pilot

This is a data-only in-process authenticated local intake slice. It opens no
socket and forwards to no URL. Call `Relay.intake(body, token)` with UTF-8 JSON;
the integer result uses HTTP-like status semantics for future adapters. The
only receiver is an in-memory mock. Neither payloads nor outcomes execute
commands, grant approvals, or invoke tools. Do not connect this prototype to
real hooks, Home Assistant, subscriptions or callbacks.

## Home Assistant test app

Event Relay is available as an amd64 or aarch64 test app for a disposable Home Assistant OS test instance. The repository build starts in deny-by-default mode and offers opt-in local bearer testing. The repository app includes optional AuthPlane and HA event subscriptions. The private full image also includes Secure MCP Tunnel. See [app setup and operation](ha-addon/DOCS.md).

<!-- HA-APP-LINKS:START -->
[![Add the Event Relay repository to Home Assistant](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Fjkrenzer%2Fmcp-event-relay.git%23relay-app-test)
[![Open Event Relay to install](https://my.home-assistant.io/badges/supervisor_app.svg)](https://my.home-assistant.io/redirect/supervisor_app/?app=8018fb31_event_relay&repository_url=https%3A%2F%2Fgithub.com%2Fjkrenzer%2Fmcp-event-relay.git%23relay-app-test)
<!-- HA-APP-LINKS:END -->

Copy the ha-addon directory into the test instance's local_apps directory and reload the app store before opening the local app button. Select the disposable test instance in My Home Assistant. For repository installation, use Add Repository first and then open Event Relay to install it. The buttons use the configured GitHub URL. The Supervisor must be able to fetch the repository from the test guest.

## Verify

Target: project-local Python 3.14 and editable Poetry packaging:

```text
poetry env use <verified-python-3.14-path>
poetry install
poetry run python check.py
```

No third-party runtime dependencies. The Poetry build backend is pinned to
published poetry-core 2.3.0. Poetry and Python
3.14 were unavailable in this session. Fallback verification uses a local venv
created with installed Python 3.13.14 and `.venv/Scripts/python.exe check.py`.
Editable installation, Python 3.14, container build, and Poetry resolution are
unverified. Do not treat fallback tests as target-runtime verification.

## Contract and limits

Exact required keys: `event_id`, `event_type`, `source`, `turn_id`, `outcome`.
Event type is exactly `coding.agent.turn_stopped`. Outcome is `success`,
`unknown`, `cancelled`, or `failure`; unknown is the synthetic default.
IDs/source/turn are 1–64 ASCII alphanumeric/dot/underscore/hyphen characters,
starting alphanumeric. JSON duplicates, extra keys, invalid UTF-8 and bodies
over 2048 bytes are rejected. Tokens require at least 32 bytes, remain in
memory and are compared using constant-time comparison. Test tokens are
synthetic fixtures; no real authentication has been configured.

Synthetic IDs are SHA-256 of canonical `[source, turn_id]`. Producers must
reuse the source/turn identity across retries. Same ID plus same normalized
event is a duplicate; differing content is a 409 conflict. Accepted is 202,
duplicate 200, malformed 400, unauthorized 401, oversized 413, full 503.
Delivery acceptance does not mean delivery or successful coding work.

Default capacity is 128 retained events; hard maximum 1024. Records are never
evicted within the process, preserving dedup while rejecting new events at
capacity. State and dedup do not survive restart. Do not use for durable
delivery. One tick tries each eligible record once; retries wait 1 then 2
seconds with default three attempts (configurable maximum five). Terminal
failure is retained; duplicates cannot restart it. The caller supplies
monotonic time. No background worker or automatic scheduler runs.

Receiver adapters implement `receive(Event)` and must bound their I/O time,
acknowledge idempotently and signal retryable delivery failures with `OSError`.
Unknown receiver exceptions propagate for diagnosis. Tick holds a lock;
adapters must not call back into the relay. The mock makes no network calls.
Future intake transports should authenticate before schema parsing and impose
request read deadlines/body limits before buffering. No arbitrary-URL
forwarder is provided. Event identifiers and outcomes are data only.

## Adapter and tooling gates

Keep the core independent: a slim Home Assistant custom integration can own
intake/lifecycle and a receiver adapter first; a standalone/add-on lifecycle
can follow. Neither is implemented or contacted. Evaluate mcp-webhook-events
as a design candidate separately; it is not a runtime dependency here.

A Copilot `agentStop` signal is not proof of success. Verify actual future hook
semantics, cancellation behavior and payload version against the owning
source before implementing a mapping. The real OpenAI MCP Events wake is a
separate owner-authorized subscription/callback gate: verify payload and dedup
there. The supplied chat/page links were not accessed and are not assumed as
verified specifications.

Read-only reference inspection of Odoo's `dotlayers.yaml`, `protonotary.yaml`,
`pyproject.toml` and devcontainer scaffold informed local structure. No Odoo
files were changed. Its role composition is Odoo-specific and is not copied.
No coordinator/agent overlays are needed for this solo slice. dotlayers.py,
protonotary.py, Serena and caut are deferred until upstream provenance, exact
versions, project-local installation and intended overlay configuration can
be verified. Existing Odoo dependency declarations alone do not verify those
tools for this project. No global settings or authentication were changed.

The devcontainer is staged and unbuilt. Its generic Microsoft image is pinned
by registry-verified digest; Poetry 2.3.0 installs only in a container venv.
The explicit verification build target asserts Python 3.14 and editable
installation metadata before running tests. Standard Docker engine access
was denied here. See `outputs/environment-checkpoint.md` at the scratch
workspace root for exact provenance, commands and remaining gaps. No automatic
installation hooks run when opening the development target.

## Rolling next queue (about 30 minutes)

1. Verify Python 3.14 and Poetry provenance, provision project-locally, perform
   editable install and rerun checks (10 minutes).
2. Verify optional tool provenance and intended existing overlay, install only
   confirmed local tooling if useful (10 minutes).
3. Add a bounded loopback-only transport adapter and integration tests, or
   durable dedup design, after choosing the next bounded requirement (10 minutes).

Check official included usage before larger work and every 5–10 minutes;
pause with a checkpoint if either window is at most 5% or uncertain. Never
use credits/resets. No live integrations are authorized by this queue.
