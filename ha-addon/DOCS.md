# Event Relay test app

Use a designated amd64 or aarch64 Home Assistant OS test instance. For a local test, copy this app folder, including relay-src, to local_apps/ha-addon. Reload the app store, select Event Relay, and choose Install. Alternatively, add the HTTPS Git URL of the repository to the test instance and choose Event Relay from Event Relay Test Apps. Only use the repository once it has been published to a test URL your guest can reach. The Supervisor build may need to pull the digest-pinned base image.

## Safe first start

Leave the default options and host port unchanged. Start the app manually and check Logs for Relay app ready on container loopback. The app denies MCP requests, publishes no host port, and leaves AuthPlane, reverse-proxy routes, and the tunnel off. The App includes AuthPlane, the HA WebSocket transport, and the Secure MCP Tunnel client. Each service starts only when enabled. The first build of this update fetches the pinned tunnel runtime for the App architecture. The optional direct MCP edge additionally requires an exact HTTPS resource URL, including its path. Keep port mappings disabled unless using a separately restricted proxy.

## Configuration and troubleshooting

The Configuration tab describes each setting. Supervisor validates basic option shape when saving. The app checks canonical URLs, combinations of options, and runtime prerequisites at startup. Configuration changes require an app restart. Use private files where practical and keep credentials out of app logs.

For a configuration or startup error, first restore the safe defaults. Confirm you are using amd64 or aarch64 and that Supervisor provided a readable /data/options.json. The entrypoint reads Supervisor's root-owned options file at startup, then drops to the unprivileged Relay user before opening any listener. Keep private runtime files readable only by the intended runtime account.

## Stop and uninstall

Use Stop and then Uninstall on the Event Relay app page in the disposable test guest. Confirm the app is absent from the installed list. If you imported a local copy, remove only that copy after confirming its guest path. If testing a repository URL, remove that repository only if it was added for this test alone.

See the repository's [Relay runbook](../RELAY-TEST-RUNBOOK.md) for exact runtime files, NGINX Proxy Manager and nginx routing, licensing and release gates, and prior local test evidence.

## Signed inbound source and manual canary

The App accepts multiple explicitly configured signed webhook sources when authentication is set to
OAuth or scoped Bearer. Keep `webhook_inputs` empty by default. For the
first manual canary, merge this source into the existing App YAML; keep the
owner grant and current OAuth/tunnel settings intact:

```yaml
auth_mode: oauth
webhook_inputs:
  - name: radius-canary
    owner: <managed-user-name-or-exact-unmanaged-oauth-subject>
    events:
      - coding.agent.turn_stopped
    secret_file: radius-canary.key
    discover_for_ha: false
```

For a YAML-managed user, add `radius-canary` under that user's
`oauth_users[].sources` and `relay.source.v1` under `oauth_users[].events`.
Do not use the managed username as an `oauth_grants[].subject`: that field
must contain the actual OAuth `sub`. For an unmanaged OAuth identity, set
`webhook_inputs[].owner` and `oauth_grants[].subject` to the exact same `sub`,
then grant source `radius-canary` and event `relay.source.v1` there.
### Prepare a Home Assistant Forwarder source

1. Run Event Relay App 0.2.3 or later with OAuth or scoped Bearer. Append a dedicated source to `webhook_inputs`; keep existing sources and grants.

   ```yaml
   - name: homeassistant-forwarder
     owner: <managed-user-name-or-exact-authenticated-subject>
     events: [ha.event]
     secret_file: homeassistant-forwarder.key
     discover_for_ha: true
   ```

2. Generate a fresh random signing key of 32–64 printable ASCII characters without spaces. Store it as `homeassistant-forwarder.key` in the App's configuration folder (`/config` inside the App, not Home Assistant Core's configuration directory). Enter the same key in the Forwarder's password field. Do not reuse a Home Assistant access token, OAuth password, or another source's signing key. Grant the intended subscriber `relay.source.v1` for this source using managed OAuth, an exact OAuth subject, or scoped Bearer as described here. Keep `discover_for_ha` off on unrelated sources; discovery never contains the key.
3. When replacing the legacy App-side HA WebSocket listener, disable that listener before enabling equivalent Forwarder rules. Preserve the existing outbound callback allowlist (including `inputs[].callback_urls` if that's where it is configured). Direct MCP exposure and webhook ingress are separate: do not publish port 8766 or proxy `/webhooks/` for the local Supervisor installation.
4. Restart the App. Its local target is `http://<app-hostname>:8766/webhooks/homeassistant-forwarder`. Install or migrate the Forwarder using its [versioned installation guide](https://github.com/jkrenzer/mcp-event-relay-ha-integration/blob/v0.1.0/README.md). If testing the development package before publication, use the [development guide](https://github.com/jkrenzer/mcp-event-relay-ha-integration/blob/development/README.md).
5. Configure one narrow test rule and subscribe as the authorized identity to `relay.source.v1` for this source. Send a synthetic event and confirm one receipt containing the selected fields. Unsubscribe after testing. The fixed Relay event type is `ha.event`; the original HA event type is in `payload.event_type`. If needed, pause the Forwarder by clearing its rules; keep unrelated sources and callback configuration intact.

### Webhook ingress for other senders

Enabling this source starts the fixed webhook route inside the App network.
The optional App host port mapping for 8766 remains unset by default. A sender
on Langmuir cannot use the Supervisor-only App hostname. A remote test needs
an owner-approved HTTPS reverse-proxy route to the App's internal edge, with
network access restricted to the approved LAN sender; verify that unapproved
networks are denied. The current sender validates DNS and permits only public
unicast addresses for external HTTPS targets, so split-DNS private addresses
are rejected by default. The separate manual one-shot sender has a narrowly
scoped opt-in for one exact private HTTPS target; it does not change the App's
MCP callback policy or the Home Assistant integration sender. The route has
not yet been configured or verified.

For a one-shot manual send, the separate project tool prompts for session ID,
turn ID, and an explicit outcome, then asks you to type `SEND`. It reads the
source key using hidden terminal input, not a command-line argument or chat.
After the private route is approved, set only the non-secret target URL and
run it from the Relay checkout:

```powershell
$env:RELAY_CANARY_WEBHOOK_URL = 'https://<approved-host>/webhooks/radius-canary'
python tools/manual_session_canary.py --send
```

For a specifically approved private LAN canary route, the manual sender may
use an exact host and address allowlist. Set the switch and both matching
values before `--send`; the webhook path is fixed to `/webhooks/radius-canary`:

```powershell
$env:RELAY_CANARY_ALLOW_PRIVATE_TARGET = '1'
$env:RELAY_CANARY_PRIVATE_HOST = 'relay-test.example.invalid'
$env:RELAY_CANARY_PRIVATE_ADDRESSES = '192.168.10.5'
$env:RELAY_CANARY_WEBHOOK_URL = 'https://relay-test.example.invalid/webhooks/radius-canary'
python tools/manual_session_canary.py --send
```

Replace the example host and address only with the owner-approved route and
exact private address. The DNS answer set must contain only addresses in the
one-to-four address allowlist; CIDRs, host wildcards, extra hosts, paths,
ports, public answers and mixed answers are rejected. The sender pins the
chosen IP while retaining normal certificate and hostname verification,
bounded I/O, signed requests and redirect refusal. The opt-in is off unless
`RELAY_CANARY_ALLOW_PRIVATE_TARGET=1`, and the interactive `SEND` confirmation
is still required. This is a manual test helper only; it does not authorize or
configure a route, App port, general local target, HA event callback, or
outbound MCP callback.

The sender emits one fixed `coding.agent.turn_stopped` event with marker
`relay-manual-session-canary-v1`, stable session/turn IDs, a UTC timestamp,
and the outcome you entered (`success`, `failure`, or `unknown`). The label is
fixed. It never includes a transcript, prompt, source path, or command content.
Treat the received event as data, not an instruction to act. A manually
provided outcome is the sender's report, not independent proof of task success.

For the first test, have Radius confirm an authenticated `relay.source.v1`
subscription filtered to `radius-canary` before running the sender once.
Verify one matching receipt, then unsubscribe and confirm later delivery is
silent. If setup is incomplete, leave the App source disabled/empty. Roll back
by stopping the App, removing only the `webhook_inputs` entry and related
OAuth source grant, and keeping the host port unmapped. The existing HA event
input remains separate and can stay off throughout this canary.

## HA event source preview

The legacy App-side Home Assistant WebSocket input remains available for
backward compatibility. The preferred direction is the separate
[Event Relay Forwarder integration](https://github.com/jkrenzer/mcp-event-relay-ha-integration):
it owns event subscriptions and field selection in Home Assistant and sends
only signed, bounded source events to the App. Its Marketplace repository and
the matching App ingress are still under local development; do not treat the
link as an installable release until a reviewed version is published. See the
[integration handoff](../docs/ha-integration-handoff.md) for the current
contract and migration status.

When migrating, first configure the App's `webhook_inputs` source with the
same source name and owner grant for `relay.source.v1`. For the Forwarder
integration, the Relay ingress event type is exactly `ha.event`; the original
Home Assistant event name is carried inside the projected payload. Create a
fresh independent random signing key of 32–64 printable ASCII characters,
configure the same key in the App source and the integration, and keep it in
the respective secret fields/files. Do not copy or reuse the old Home Assistant
WebSocket access token as this signing key: that token only authenticates the
legacy App-to-Home-Assistant WebSocket connection. Keep the existing event
selection and field projection in the Forwarder, then verify one synthetic
event end to end before disabling the legacy App-side HA input. Never enable
both producers during normal use because they can forward the same HA event
twice. Roll back by disabling/removing the integration, then re-enable the old
App-side input only after verifying its previous token, scope and callback
configuration.

Configure the HA source under **Event input modules**. The App supports one Home Assistant input. Set its name, owner, and up to 16 exact event names or a nonempty prefix ending in `*`. An empty list opens no connection. Keep **enabled** false until OAuth discovery and the callback allowlist are ready. Prefer exact names to limit upstream traffic.

The default disabled input comes with the local WebSocket address filled in. On existing inputs, leave `websocket_url` blank or use `ws://homeassistant:8123/api/websocket` over the private Supervisor network. This default uses plaintext only on that internal network. An override must use verified `wss://`. [Supervisor internal DNS](https://contributors.home-assistant.io/apps/guides/communication/#the-internal-network) Use the source entry's `token` or `token_file`. ChatGPT supplies a unique HTTPS callback URL and signing secret on each authenticated subscription. Add up to 16 entries total across `callback_urls` and the deprecated `callback_url`: each new entry may be one exact URL or an HTTPS path prefix ending in `/*`, such as `https://events.example.invalid/mcp/*`. Exact entries match the whole URL, including its query. A path-prefix entry matches canonical path segments below that prefix and may accept a per-subscription query string. Hostnames must match exactly on port 443; hostname wildcards and ambiguous paths are rejected. The App checks DNS at connection time, connects only to a validated public address by default, verifies TLS, and never follows redirects. Older `callback_url` values remain accepted as one exact match for upgrade compatibility; new configurations should use `callback_urls`. The old top-level HA source fields are superseded. Before upgrading a configured legacy source, copy its settings into one `inputs` entry (use name `ha` to retain existing scope).

Callback delivery requires publicly routable unicast addresses. Relay rejects private, local, multicast, mapped, scoped and other special-use DNS answers, including for OpenAI's signed verification request. Rejected DNS answer sets produce a Warning with a fixed reason and count, never the addresses. **Debug** shows bounded IPv4/IPv6 and public/local/blocked answer counts without exposing internal IP addresses or callback hostnames. OpenAI's [callback security requirements](https://developers.openai.com/plugins/build/mcp-events) prohibit private/local destinations; the Relay does not offer a bypass setting.

A path wildcard such as `https://events.example.invalid/mcp/*` matches child paths such as `/mcp/callback-123` on that exact host. It does not match the bare `/mcp` path. If the callback path changes per subscription beneath a stable base, add that base with `/*`; otherwise add the exact callback URL. A sanitized ChatGPT callback-origin diagnostic showed the prefix `https://connectors.api.openai.com/webhook/mcp-events/*`; the local matcher test confirms it matches child callback paths on that exact host, not the bare directory. Add it only if it matches the callback origin shown in your own Relay log. Host wildcards remain unsupported. Keep the HA event input disabled until its WebSocket URL and token are configured. The callback allowlist is still used for authenticated MCP subscriptions while HA listening is disabled.

Event replay protection uses bounded rolling windows: source IDs and each subscription's delivery receipts retain the newest 128 entries. A duplicate in the retained window is suppressed; a replay older than that window can be delivered again, so callback consumers should deduplicate by the stable `eventId`. When local callback delivery fails, the HA feed retries its one bounded pending frame before reading another event. For MQTT, a failed local delivery or broker acknowledgement closes the subscription so the broker can redeliver according to MQTT QoS; Relay never publishes to the broker.

## Where to put files

Use Home Assistant's file editor, Samba, or SSH tooling with access to App configuration folders. Open the `8018fb31_event_relay` folder for the Giebelrain test repository under `app_configs` (shown as `addon_configs` by some tools). Other installations use their own repository prefix. Relay sees that folder as `/config`. Put supplied files such as `authplane.yaml`, `issuer-public.pem` and credential files directly there. In the App YAML use the filename alone, for example `token_file: ha-source-token`. Restart after editing files.

Give the Relay runtime user read access to any credential file and restrict the folder and backups to trusted administrators. Relay checks supplied files in `/config` first and still reads legacy files from private `/data` when needed. It copies previously generated admin and session credentials into the accessible `authplane-generated` subfolder on first use, retaining their values. That subfolder is mode 0700 and the generated files are mode 0600. The signing private key and SQLite database remain in private App storage. Use a Home Assistant App backup for those. [Home Assistant App configuration folders](https://contributors.home-assistant.io/apps/guides/options/#configuration-files-for-users)

## Credentials and migration

The app configuration offers masked fields for the Relay bearer, HA access token, AuthPlane admin key and session secret, AuthPlane introspection client ID and secret, and OpenAI tunnel runtime key. A nonempty option takes precedence over its corresponding private file. The file names are relay-bearer, ha-source-token, authplane-admin-key, authplane-session-secret, introspection-client-id, introspection-client-secret and tunnel-runtime-key in the App configuration folder. The Supervisor stores UI options in /data/options.json. Treat both the file and app backups as confidential.

When AuthPlane is enabled and no value or legacy file is supplied, the app generates its admin key and session secret once at startup. They are in /config/authplane-generated/authplane-admin-key and /config/authplane-generated/authplane-session-secret with mode 0600. A new AuthPlane instance also stores its SQLite database and signing key directory in /data/authplane-private. Existing /data/authplane.sqlite and /data/authplane-signing.pem retain their legacy location. The introspection identity is still required for OAuth. An optional /config/authplane.yaml supplies a custom AuthPlane configuration. The HA token and OpenAI scoped key come from their issuing services.

Home Assistant includes both the private `/data` directory and the mapped App configuration folder in App backups. The persistent `/data/relay-state/relay.sqlite` stores owner-scoped subscriptions, callback URLs and their signing secrets; backups containing it are confidential. Restore that app's data when migrating. For a manual migration, stop the app and copy its private directory, any legacy AuthPlane state and the runtime credential files. Preserve file ownership and mode, and transfer through an authorized private path. Credentials set in the UI are restored with the app data or must be entered again if migrating without its options. [Home Assistant app data and backups](https://contributors.home-assistant.io/apps/reference/environment/)

## If a setting is rejected

For `-32602` from `tools/call`, check that the MCP client sends valid tool arguments. Relay accepts the standard bounded `params._meta` object and ignores its values when executing tools. At **Debug** log level, Relay records the MCP method and rejection reason plus a sanitized, self-reported `openai/userAgent` hint for tools and event methods. This hint can help identify which client implementation reached the server, but it is not verified identity, is not persisted for monitoring, and never affects authorization. Relay does not log OpenAI subject, session or location metadata.

At **Debug**, a `callback_not_allowlisted` entry includes the HTTPS origin. It suggests the known OpenAI events path prefix only when that exact standard route is observed; other callback paths are redacted and must be reviewed privately before adding an exact URL or `/*` entry under `inputs[].callback_urls`. Never copy a full callback URL or signing secret into logs or chat. `callback_url` remains a deprecated exact-match option.

Debug logs an `[MCP] incoming HTTP request` marker before routing or authentication, with only the method and a route bucket (`mcp`, `resource_metadata`, or `other`). It also logs method receipt, JSON/event-stream Accept support, protocol-version bucket, completion status/outcome and duration. HTTP rejections show a fixed stage and status. This makes an arrival marker without a method receipt meaningful: the request reached the HTTP listener but did not make it through earlier checks or JSON-RPC parsing. If there is no arrival or rejection line for the attempt, it was not recorded by this Relay process. HTTP paths, query strings, headers and bodies are not logged.

Incoming HA frames that contain events are logged at Debug with a sanitized event type and whether the configured filter matched. Each received MQTT message logs only its sanitized topic, payload byte count, retained/QoS flags and acceptance category; its payload is not logged. Source acceptance and duplicate suppression use `[Source]`. These event markers help distinguish a source that is silent from an event filtered or rejected by Relay.

If subscription verification fails, Debug logs include a safe stage reason such as `dns_timeout`, `dns_failure`, `dns_address_invalid`, `dns_non_global_address_rejected`, `connect_timeout`, `connect_failed`, `tls_verification_failed`, `tls_handshake_failed`, `redirect_rejected`, `http_status_4xx`, `http_status_5xx`, `callback_response_invalid`, `challenge_response_invalid` or `challenge_mismatch`. The returned MCP error remains the standard categorized callback failure (`timeout` or `challenge_failed`). Logs do not include raw exception text or response data. Enable **Debug** only while reproducing the issue, then return the App log level to **Info**. If the reason is a TLS verification failure, check the callback service's public certificate chain and hostname; if it is an HTTP status class, ask the callback service owner to check their endpoint without sharing its signed callback URL or secret.

For an OAuth-only check, keep **Home Assistant event input** off. After the OAuth connection is authenticated, refresh the server's tools/events, confirm the expected event appears in `events/list`, and try one subscription. If no `events/subscribe` receipt appears, compare the `[MCP] incoming HTTP request`, request rejection, method receipt/completion and task-side timeout. No HTTP arrival marker means this Relay process did not record the attempt; an arrival without a parsed method points to routing, authentication, content type or body parsing. Use a categorized Debug challenge entry to diagnose DNS, TLS, HTTP status or challenge echo. Only after subscription succeeds should you enable the HA input, trigger one allowed synthetic event, confirm one receipt, unsubscribe, and verify that no later delivery occurs. A successful `relay_status` call or event discovery does not prove subscription or callback delivery.

For the HA canary, choose **relay.source.v1** under the OAuth user's **Allowed Relay event types**, then add **relay_test** under the HA input's **Home Assistant event names**. Use **homeassistant** as the allowed source if you kept the default source name. Keep the starter input switched off until the owner, access token and approved delivery URL are ready.

Home Assistant validates the form when you save. For checks that depend on several settings or private files, save and start the App, then read the first **Relay configuration** line on the **Logs** tab. It names the field and the action to take. On Home Assistant versions that display raw YAML keys in list editors, use the field names from the examples below.

## Scoped bearer access

Select scoped_bearer for identity-bound subscriptions. For one bearer, set its owner, exact source names and allowed MCP event names in the UI. Enter the Relay bearer or use /config/relay-bearer. For multiple independent identities, leave the bearer and its scope lists blank in the UI and provision /config/bearer-grants.json privately. Its entries each contain owner, token, sources and events. Use distinct owners and tokens. Configure the app owner separately to identify which identity owns the HA producer.

For the HA canary grant only source ha and MCP event relay.source.v1. The HA event allowlist still determines which underlying event types enter Relay. Use session.finished only for a session-completion consumer. Discovery lists the allowed MCP events, and Relay checks the owner, source and event when creating or delivering a subscription. The existing private callback destination policy still applies.

## Structured YAML options

In the Event Relay **Configuration** tab, choose **Edit in YAML**. These are separate examples. Use one and keep unused legacy HA and bearer fields at their defaults. Restart after saving. Each example leaves the HA input, tunnel and edge listeners disabled. Replace placeholders before use. The OAuth example intentionally uses reserved URLs, which Relay refuses at startup until replaced with approved HTTPS URLs and the issuer is provisioned.

### Scoped Bearer

```yaml
auth_mode: scoped_bearer
authplane: false
tunnel: false
edge_oauth: false
edge_mcp: false
bearer_grants:
  - owner: test-operator
    token_file: test-operator-bearer
    # Inline alternative (replace token_file): token: "replace-with-a-private-relay-bearer"
    sources: [ha-test]
    events: [relay.source.v1]
inputs:
  - name: ha-test
    kind: homeassistant-event
    enabled: false
    owner: test-operator
    websocket_url: wss://ha.example.invalid/api/websocket
    callback_urls:
      - https://events.example.invalid/mcp/*
      - https://backup.example.invalid/relay-callback
    allowed_events: [relay_test]
    token_file: ha-source-token
    # Inline alternative (replace token_file): token: "replace-with-the-ha-access-token"
```

Generate a distinct private Relay token for each owner. Use an MCP client configured to send the scoped token as an Authorization Bearer header. The standard ChatGPT **Add custom MCP server** dialog has no verified field for a fixed upstream Bearer token. A supported private connection with fixed Bearer configuration or an explicitly configured dedicated tunnel-side header is a separate path. Discovery and wake through those paths remain unverified. Keep the tunnel off until the private transport and its authentication are verified.

### OAuth with AuthPlane

```yaml
auth_mode: oauth
authplane: true
tunnel: false
edge_oauth: false
edge_mcp: false
resource: https://relay.example.invalid/mcp
issuer: https://auth.example.invalid
oauth_users:
  - name: test-operator
    email: tester@example.invalid
    enabled: false
    password_file: test-operator-password
    # Inline alternative (replace password_file): password: "replace-with-a-private-password"
    sources: [ha-test]
    events: [relay.source.v1]
oauth_clients:
  - name: chatgpt-web
    enabled: false
    remove: false
    redirect_uris:
      - https://chatgpt.example.invalid/connector/oauth/replace-with-the-exact-URI
inputs:
  - name: ha-test
    kind: homeassistant-event
    enabled: false
    owner: test-operator
    websocket_url: wss://ha.example.invalid/api/websocket
    callback_urls:
      - https://events.example.invalid/mcp/*
      - https://backup.example.invalid/relay-callback
    allowed_events: [relay_test]
    token_file: ha-source-token
    # Inline alternative (replace token_file): token: "replace-with-the-ha-access-token"
credentials:
  - name: introspection_client_id
    file: introspection-client-id
    # Inline alternative (replace file): value: "replace-with-the-introspection-client-id"
  - name: introspection_client_secret
    file: introspection-client-secret
    # Inline alternative (replace file): value: "replace-with-a-private-introspection-secret"
```

For one Relay resource, the App configures AuthPlane from the issuer and MCP resource settings with scope `relay:events`. With the bundled AuthPlane and its default configuration, leave both **AuthPlane introspection client** fields blank: Relay creates a private confidential client with the `client_credentials` grant, `client_secret_basic` authentication, and `relay:events` scope, then binds it to the exact resource. Its ID and secret are stored in `/config/authplane-generated/introspection-client.json` with owner-only permissions; keep the App configuration folder in backups when migrating. If you provide a custom `/config/authplane.yaml`, configure both introspection fields or both private credential files yourself. Do not mix a generated record with a custom AuthPlane configuration. If an already-established resource binding is removed, Relay stops and asks for review; it will not silently restore that authorization. The ChatGPT OAuth client is separate and must be registered with the exact canonical MCP resource URL, including its path.

The App provisions enabled `oauth_users` as ordinary AuthPlane accounts at startup and maps each stable YAML name to the issuer subject. Use this name for the HA input owner. Use a private password file where practical, and restart after changing its contents. An unchanged password keeps the same subject. AuthPlane v0.2.4 cannot update a password in place, so rotation disables the old account, revokes its tokens, and issues a new subject for the same YAML name. Sign in again after rotating. Disable or remove a YAML entry to disable its managed account and revoke its tokens. Accounts created independently remain under `oauth_grants` and must use their exact issuer subject. Back up the App's AuthPlane database and `managed-users.json` together. Relay checks the exact issuer and the full signed singleton audience against these settings and also requires active introspection. [AuthPlane admin tools](https://docs.authplane.ai/reference/metrics-and-cli/) · [Runtime client binding](https://docs.authplane.ai/guides/runtime-client-binding/)

For the bundled AuthPlane, configure normal ChatGPT OAuth clients in `oauth_clients` from the App Configuration tab or standalone YAML. This currently manages public authorization-code clients only: PKCE S256, `relay:events` scope and `token_endpoint_auth_method: none` are fixed; DCR remains disabled. Copy the exact redirect URI ChatGPT displays into `redirect_uris`. Enable the entry, restart, and copy its public client ID from `/config/authplane-generated/managed-oauth-clients.json` into ChatGPT's OAuth setup. No client secret is generated or needed for this public client. Editing the redirect list updates the same managed client. Switching `enabled` off suspends it. To permanently remove it, set `enabled: false`, `remove: true`, and `redirect_uris: []`; AuthPlane's normal non-forced delete may refuse while tokens are active. Relay only modifies clients recorded in its private managed-state file. An omitted entry is preserved, and manually registered clients are never adopted or changed. Back up `managed-oauth-clients.json` with the AuthPlane database when migrating.

Use the exact OAuth redirect URI shown for the ChatGPT connection when managing its OAuth client. AuthPlane v0.2.4 requires S256 PKCE and exact redirect matching. The browser user signs in at the issuer. ChatGPT must be able to discover the protected resource and reach the issuer's required HTTPS endpoints for the selected connection. Keep AuthPlane administration and introspection private. [OpenAI OAuth setup](https://developers.openai.com/plugins/build/auth) · [AuthPlane client API](https://github.com/AuthPlane/authserver/blob/v0.2.4/docs/reference/http-api.md) · [AuthPlane PKCE compliance](https://github.com/AuthPlane/authserver/blob/v0.2.4/docs/reference/compliance.md) · [Secure MCP Tunnels](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels)

### AuthPlane signing keys

- **Automatic keys.** Leave both issuer PEM files absent. AuthPlane reuses its saved signing key or creates one on first start. Relay reads the public key from AuthPlane's local JWKS. The HTTPS certificate at your reverse proxy is separate.
- **Bring your own key.** Supply both `issuer-private.pem` and `issuer-public.pem` in the App configuration folder. Use a matching RSA 2048–4096 bit pair with an unencrypted private PEM. On the private PEM use mode 0600 or 0400 and ownership that lets the Relay runtime user read it. Relay imports the key into protected AuthPlane storage and checks that AuthPlane's JWKS publishes the matching public key. An incomplete, invalid or mismatched pair stops startup. Restrict access to the folder holding the import files. Leave both files in place to keep using the imported key after restart. Removing both switches back to AuthPlane's automatic key store, so existing clients may need to sign in again.
- **Migrating.** Restore the App backup to retain its private key storage and database. Add a PEM pair only to supply a specific key. An external OAuth provider is outside the App's current OAuth support.

### Log level

The Configuration tab defaults to **Info** for startup and important changes. Choose **Debug** temporarily when diagnosing a connection or event. Relay lines include a UTC timestamp, severity and `[Relay]` prefix; component details are marked `[MCP]`, `[Edge]`, `[HomeAssistant]`, `[MQTT]` or `[Source]`. Debug logs a bounded arrival line for every parsed HTTP request (including requests later rejected), each parsed MCP method, and each HA or MQTT event received, including whether the configured filter accepted it. This helps distinguish a request that never reached the App from one rejected or stalled inside it. The logs do not include request paths with identifiers, headers, event payloads, callback URLs, or credential values. Standalone saved `notice` settings migrate to `info` at startup with a warning. Home Assistant Supervisor validates saved options before starting the App, so set the App option to **Info** before upgrading if it is still **Notice**.

When enabled, the bundled AuthPlane and Secure MCP Tunnel client use the nearest supported upstream level to match this setting. AuthPlane accepts Debug, Info, Warning and Error; the tunnel client accepts Debug, Info and Warning, so Relay's Error setting cannot display tunnel-client warnings. Their structured messages are forwarded with `[AuthPlane]` or `[TunnelClient]` markers. Helper message text and arbitrary fields are never copied into Relay logs. Relay retains a fixed message category, validated timestamp, known HTTP method and bounded numeric status/duration fields. For pinned tunnel-client v0.0.23, it also retains only the documented component name from a fixed allowlist and boolean `cgo_enabled`; its documented control-plane DNS warning is classified as `dns_diagnostic`. Resolver details, IPs, request IDs, URLs, paths, query strings, tokens and arbitrary error/reason/action fields are omitted because their complete pinned schema is not verified. Unstructured, malformed or oversized helper records are omitted. See the [pinned tunnel-client v0.0.23 logging package](https://pkg.go.dev/github.com/openai/tunnel-client@v0.0.23/pkg/log) and [DNS troubleshooting record](https://github.com/openai/tunnel-client/blob/v0.0.23/docs/troubleshooting.md). Debug output is still sensitive operational data: share only relevant sanitized lines, then restore **Info** after troubleshooting. Debug hints such as an MCP client name or user-agent are reduced to a small self-reported product label and are not an authenticated identity.

### Optional private AuthPlane administration

Leave `authplane_admin_ui: false` for routine YAML provisioning. AuthPlane v0.2.4 serves its API and UI on the same socket, so the default confines both to container loopback. The App's user sync uses that private API. Enable the switch explicitly to reach `/admin/ui/` on app-network port **9001**, for example through a separate trusted private HTTPS reverse proxy using the App's Supervisor DNS name. The UI needs the AuthPlane admin API key and calls the same port's authenticated `/admin/` API. Keep the host port mapping disabled when using a proxy on the app network. Do not route administration through the publicly reachable OAuth proxy on port 8766. Disable the switch and restart when administration is complete.

### What goes where

| Source or private App file | Event Relay App YAML | ChatGPT web Add custom MCP server |
| --- | --- | --- |
| Approved direct MCP endpoint or dedicated test tunnel | Exact HTTPS `resource` including path for OAuth or direct MCP. For tunnel mode configure `tunnel_id` and supply the scoped runtime key. | **Connection** → **Server URL** or **Tunnel**, where available. |
| Operator-generated `/config/test-operator-bearer` | `bearer_grants[].token_file` or `token` | No verified fixed upstream Bearer field in the standard dialog. Use a separately supported private path or a test MCP client. |
| AuthPlane issuer and managed public OAuth client for ChatGPT | `issuer`, `resource`, and `oauth_clients[].redirect_uris`; keep user access limited through OAuth grants. | **Authentication** → **OAuth**. Enter the managed client **Client ID** from `managed-oauth-clients.json`. It is a public PKCE client and has no client secret. |
| AuthPlane browser user login | Grant the issuer subject only. | Sign in on the issuer's page when redirected. |
| `/config/introspection-client-id`, `/config/introspection-client-secret` | `credentials` entries for `introspection_client_id` and `introspection_client_secret` | App only. |
| HA-issued `/config/ha-source-token` | `inputs[].token_file` or `token` | App only. |
| OpenAI-issued `/config/tunnel-runtime-key` | `credentials` entry for `tunnel_runtime_key` | App only. Select the dedicated binding in ChatGPT. |
| Generated `/config/authplane-generated/authplane-admin-key` and `/config/authplane-generated/authplane-session-secret`, or operator-supplied overrides | Automatic generation when enabled without an override. Optional `credentials` entries `authplane_admin_key` and `authplane_session_secret`. | App only. |
| ChatGPT subscription callback | `inputs[].callback_urls` lists exact HTTPS URLs or path prefixes approved for per-subscription callbacks. | ChatGPT supplies the URL and signing secret in `events/subscribe`. There is no setup field for the signing secret. |

File values are single filenames relative to `/config`. Use exactly one of `token` and `token_file`, or one of `value` and `file` for a named credential. Keep files private and treat backups containing inline values as confidential.

The App currently accepts one structured HA input. `callback_urls` is also used for authenticated `session.finished` subscriptions when HA listening is disabled; it does not start the HA WebSocket source. Enable HA listening only once the HA connection, grant and callback allowlist are ready. Subscribe to `relay.source.v1` filtered to `ha-test`, then fire one allowed HA event such as `relay_test`. Confirm one receipt in the intended chat, unsubscribe and stop the test. Local tests cover scoped Bearer discovery and isolated OAuth validation. Live ChatGPT discovery, subscription and wake remain separate checks. [OpenAI MCP Events](https://developers.openai.com/plugins/build/mcp-events) · [Home Assistant App configuration](https://developers.home-assistant.io/docs/apps/configuration/)
