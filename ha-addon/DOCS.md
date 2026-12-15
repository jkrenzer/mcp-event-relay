# Event Relay test app

Use a designated amd64 or aarch64 Home Assistant OS test instance. For a local test, copy this app folder, including relay-src, to local_apps/ha-addon. Reload the app store, select Event Relay, and choose Install. Alternatively, add the HTTPS Git URL of the repository to the test instance and choose Event Relay from Event Relay Test Apps. Only use the repository once it has been published to a test URL your guest can reach. The Supervisor build may need to pull the digest-pinned base image.

## Safe first start

Leave the default options and host port unchanged. Start the app manually and check Logs for Relay app ready on container loopback. The app denies MCP requests, publishes no host port, and leaves AuthPlane, reverse-proxy routes, and the tunnel off. The repository image includes Relay, optional AuthPlane and the HA WebSocket transport. The tunnel client is available in the separately built private image.

For a local bearer test, provide a synthetic private /data/relay-bearer file through a guest-approved private file path and select Bearer authentication. Private runtime files are independent of the Supervisor options and must be readable by the app process. The optional direct MCP edge additionally requires an exact HTTPS resource URL, including its path. Keep the port mapping disabled unless testing a separately restricted HTTPS reverse proxy. The app does not expose a producer or callback as part of this test.

## Configuration and troubleshooting

The Configuration tab describes each setting. Supervisor validates basic option shape when saving. The app checks canonical URLs, combinations of options, and runtime prerequisites at startup. Configuration changes require an app restart. Use private files where practical and keep credentials out of app logs.

If the tunnel binary is missing, leave the tunnel off or use the private full image. For a configuration or startup error, first restore the safe defaults. Confirm you are using amd64 or aarch64 and that Supervisor provided a readable /data/options.json. The entrypoint reads Supervisor's root-owned options file at startup, then drops to the unprivileged Relay user before opening any listener. Keep private runtime files readable only by the intended runtime account.

## Stop and uninstall

Use Stop and then Uninstall on the Event Relay app page in the disposable test guest. Confirm the app is absent from the installed list. If you imported a local copy, remove only that copy after confirming its guest path. If testing a repository URL, remove that repository only if it was added for this test alone.

See the repository's [Relay runbook](../RELAY-TEST-RUNBOOK.md) for private full-image staging, exact runtime files, NGINX Proxy Manager and nginx routing, licensing and release gates, and prior local test evidence.

## HA event source preview

Enable HA event subscriptions and supply up to 16 exact event names or a nonempty prefix ending in *. An empty list opens no connection. Prefix entries share a catch-all HA subscription and Relay filters locally. Use exact entries when practical to limit traffic at the source.

Active delivery requires OAuth or scoped Bearer mode, the approved HA WebSocket URL and the exact HTTPS callback URL. Enter both URLs in the app options, or leave both blank to load the existing private ha-source.json file under /data using the websocket and callback keys. Keep the approved HA runtime token in /data/ha-source-token. The app scopes the legacy ha source to the configured owner. This path is under local test. Ask for approval before enabling it against a real HA instance or callback.

## Credentials and migration

The app configuration offers masked fields for the Relay bearer, HA access token, AuthPlane admin key and session secret, AuthPlane introspection client ID and secret, and OpenAI tunnel runtime key. A nonempty option takes precedence over its corresponding private file. The file names are relay-bearer, ha-source-token, authplane-admin-key, authplane-session-secret, introspection-client-id, introspection-client-secret and tunnel-runtime-key under /data. The Supervisor stores UI options in /data/options.json. Treat both the file and app backups as confidential.

When AuthPlane is enabled and no value or legacy file is supplied, the app generates its admin key and session secret once at startup. They are in /data/authplane-private/authplane-admin-key and /data/authplane-private/authplane-session-secret with mode 0600. A new AuthPlane instance also stores its SQLite database and signing key in /data/authplane-private. Existing /data/authplane.sqlite and /data/authplane-signing.pem retain their legacy location. The reviewed /data/authplane.yaml and provisioned introspection identity are still required where applicable. The HA token and OpenAI scoped key come from their issuing services.

Home Assistant includes the private /data directory in app backups. Restore that app's data when migrating. For a manual migration, stop the app and copy its private directory, any legacy AuthPlane state and the runtime credential files. Preserve file ownership and mode, and transfer through an authorized private path. Credentials set in the UI are restored with the app data or must be entered again if migrating without its options. [Home Assistant app data and backups](https://contributors.home-assistant.io/apps/reference/environment/)

## Scoped bearer access

Select scoped_bearer for identity-bound subscriptions. For one bearer, set its owner, exact source names and allowed MCP event names in the UI. Enter the Relay bearer or use /data/relay-bearer. For multiple independent identities, leave the bearer and its scope lists blank in the UI and provision /data/bearer-grants.json privately. Its entries each contain owner, token, sources and events. Use distinct owners and tokens. Configure the app owner separately to identify which identity owns the HA producer.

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
    callback_url: https://callback.example.invalid/events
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
oauth_grants:
  - subject: registered-test-subject
    sources: [ha-test]
    events: [relay.source.v1]
inputs:
  - name: ha-test
    kind: homeassistant-event
    enabled: false
    owner: registered-test-subject
    websocket_url: wss://ha.example.invalid/api/websocket
    callback_url: https://callback.example.invalid/events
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

Provide the reviewed AuthPlane server settings at `/data/authplane.yaml`. Provision the test user and clients via the private AuthPlane admin interface or supported admin CLI/API. The App YAML grants permissions to an existing subject. Use the actual signed token's `sub` as both the grant subject and the HA input owner. Register the exact canonical MCP resource URL, including its path, with scope `relay:events`. Relay checks the exact issuer and the full signed singleton audience against these settings and also requires active introspection. Bind the separate confidential introspection client to that resource using its actual client ID. [AuthPlane admin tools](https://docs.authplane.ai/reference/metrics-and-cli/) · [Runtime client binding](https://docs.authplane.ai/guides/runtime-client-binding/)

Use the exact OAuth redirect URI shown for the ChatGPT connection when registering its OAuth client. The authorization-code flow uses S256 PKCE. The browser user signs in at the issuer. ChatGPT must be able to discover the protected resource and reach the issuer's required HTTPS endpoints for the selected connection. Keep AuthPlane administration and introspection private. [OpenAI OAuth setup](https://developers.openai.com/plugins/build/auth) · [Secure MCP Tunnels](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels)

### What goes where

| Source or private App file | Event Relay App YAML | ChatGPT web Add custom MCP server |
| --- | --- | --- |
| Approved direct MCP endpoint or dedicated test tunnel | Exact HTTPS `resource` including path for OAuth or direct MCP. For tunnel mode configure `tunnel_id` and use the separately built private image. | **Connection** → **Server URL** or **Tunnel**, where available. |
| Operator-generated `/data/test-operator-bearer` | `bearer_grants[].token_file` or `token` | No verified fixed upstream Bearer field in the standard dialog. Use a separately supported private path or a test MCP client. |
| AuthPlane issuer and registered OAuth client for ChatGPT | `issuer`, `resource`, and the user's actual `oauth_grants[].subject` | **Authentication** → **OAuth**. Supply the ChatGPT OAuth client's **Client ID** and **Client Secret** if the UI prompts for preregistered confidential client credentials. |
| AuthPlane browser user login | Grant the issuer subject only. | Sign in on the issuer's page when redirected. |
| `/data/introspection-client-id`, `/data/introspection-client-secret` | `credentials` entries for `introspection_client_id` and `introspection_client_secret` | App only. |
| HA-issued `/data/ha-source-token` | `inputs[].token_file` or `token` | App only. |
| OpenAI-issued `/data/tunnel-runtime-key` | `credentials` entry for `tunnel_runtime_key` | App only. Select the dedicated binding in ChatGPT. |
| Generated `/data/authplane-private/authplane-admin-key` and `/data/authplane-private/authplane-session-secret`, or operator-supplied overrides | Automatic generation when enabled without an override. Optional `credentials` entries `authplane_admin_key` and `authplane_session_secret`. | App only. |
| ChatGPT subscription callback | `inputs[].callback_url` must match the exact approved HTTPS destination before Relay accepts a subscription. | ChatGPT supplies the URL and signing secret in `events/subscribe`. There is no setup field for the signing secret. |

File values are single filenames relative to `/data`. Use exactly one of `token` and `token_file`, or one of `value` and `file` for a named credential. Keep files private and treat backups containing inline values as confidential.

The App currently accepts one structured HA input. Enable it only once the HA connection, grant and exact callback are approved. Subscribe to `relay.source.v1` filtered to `ha-test`, then fire one allowed HA event such as `relay_test`. Confirm one receipt in the intended chat, unsubscribe and stop the test. Local tests cover scoped Bearer discovery and isolated OAuth validation. Live ChatGPT discovery, subscription and wake remain separate checks. [OpenAI MCP Events](https://developers.openai.com/plugins/build/mcp-events) · [Home Assistant App configuration](https://developers.home-assistant.io/docs/apps/configuration/)
