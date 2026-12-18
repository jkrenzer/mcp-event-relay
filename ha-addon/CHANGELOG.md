# Event Relay App changelog

## 0.2.3

- Add scoped, signed webhook ingress for independent event producer sources,
  including the Event Relay Home Assistant Forwarder integration.
- Keep Home Assistant event selection and per-event field projection in the
  Forwarder integration; the App accepts its fixed `ha.event` envelope only
  when that source is explicitly configured and authorized.
- Preserve the legacy Home Assistant WebSocket input and existing MCP callback
  allowlist behavior. All event inputs and network listeners remain disabled
  by default.

This release contains no live Home Assistant settings, credentials, or
installation state.
