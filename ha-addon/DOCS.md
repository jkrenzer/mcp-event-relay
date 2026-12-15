# Event Relay test app

Use a designated amd64 or aarch64 Home Assistant OS test instance. For a local test, copy this app folder, including relay-src, to local_apps/ha-addon. Reload the app store, select Event Relay, and choose Install. Alternatively, add the HTTPS Git URL of the repository to the test instance and choose Event Relay from Event Relay Test Apps. Only use the repository once it has been published to a test URL your guest can reach. The Supervisor build may need to pull the digest-pinned base image.

## Safe first start

Leave the default options and host port unchanged. Start the app manually and check Logs for Relay app ready on container loopback. The app denies MCP requests, publishes no host port, and leaves AuthPlane, reverse-proxy routes, and the tunnel off. The repository image includes Relay, optional AuthPlane and the HA WebSocket transport. The tunnel client is available in the separately built private image.

For a local bearer test, provide a synthetic private /data/relay-bearer file through a guest-approved private file path and select Bearer authentication. Private runtime files are independent of the Supervisor options and must be readable by the app process. The optional direct MCP edge additionally requires an exact HTTPS resource URL, including its path. Keep the port mapping disabled unless testing a separately restricted HTTPS reverse proxy. The app does not expose a producer or callback as part of this test.

## Configuration and troubleshooting

The Configuration tab describes each setting. Supervisor validates basic option shape when saving. The app checks canonical URLs, combinations of options, and runtime prerequisites at startup. Configuration changes require an app restart. Keep credentials out of Options and app logs.

If the tunnel binary is missing, leave the tunnel off or use the private full image. For a configuration or startup error, first restore the safe defaults. Confirm you are using amd64 or aarch64 and that Supervisor provided a readable /data/options.json. The entrypoint reads Supervisor's root-owned options file at startup, then drops to the unprivileged Relay user before opening any listener. Keep private runtime files readable only by the intended runtime account.

## Stop and uninstall

Use Stop and then Uninstall on the Event Relay app page in the disposable test guest. Confirm the app is absent from the installed list. If you imported a local copy, remove only that copy after confirming its guest path. If testing a repository URL, remove that repository only if it was added for this test alone.

See the repository's [Relay runbook](../RELAY-TEST-RUNBOOK.md) for private full-image staging, exact runtime files, NGINX Proxy Manager and nginx routing, licensing and release gates, and prior local test evidence.

## HA event source preview

Enable HA event subscriptions and supply up to 16 exact event names or a nonempty prefix ending in *. An empty list opens no connection. Prefix entries share a catch-all HA subscription and Relay filters locally. Use exact entries when practical to limit traffic at the source.

Active delivery requires OAuth mode, the approved HA WebSocket URL and the exact HTTPS Radius callback URL. Enter both URLs in the app options, or leave both blank to load the existing private ha-source.json file under /data using the websocket and callback keys. Keep the approved HA runtime token in /data/ha-source-token. The app scopes the ha source to the configured OAuth owner. This path is under local test. Ask for approval before enabling it against a real HA instance or callback.
