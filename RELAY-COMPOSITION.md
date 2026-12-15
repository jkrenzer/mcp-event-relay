# Architecture decision: composable Event Relay

Status: agreed direction, 2026-12-14; APIs below are illustrative and not implemented. AuthPlane test preparation is independent of this decision.

The same Python package should run standalone and embed into a larger host without starting its own HTTP server, process, subscriptions, or workers on import.

- Core: keep event normalization, subscriptions, delivery, ownership checks, and source contracts independent of FastMCP, FastAPI, and Typer. Inject runtime configuration, storage, and a verified principal explicitly. One core for standalone, embedded, and HA adapters.
- MCP: prefer a thin optional FastMCP adapter. A host should be able to mount a local Relay server with the namespace relay, or proxy to a separately deployed Relay when process isolation is desired. The host owns transport/auth; the core still enforces per-operation scopes and owner isolation. Never infer identity from event payloads or assume parent session state propagates across mounts.
- REST: expose an APIRouter for include_router when the host shares authentication and OpenAPI. Offer a separately mountable ASGI sub-app only when endpoint or documentation isolation is desired. The host explicitly owns startup/shutdown and trusted external URLs under prefixes; do not assume mounted sub-app lifespan or OAuth discovery routes are wired automatically.
- CLI: expose a Typer command group for add_typer, with the standalone entry point calling the same group. Make context, configuration, and output explicit; don't take over host logging, env or process whenever imported.
- Packaging: keep adapter dependencies opt-in; standalone extra can compose the desired adapters. Explicit factories can expose MCP, REST, and CLI without activating workers. Sources remain optional plugins. An OAuth issuer is an independent optional companion service, not a dependency of core.

First implementation gate: after the separate AuthPlane fixture, agree the public package boundary and prove one non-mutating core operation in standalone and in all three host contexts. Test clean import, namespacing/prefixes, identity/scopes, and single lifecycle ownership. Separately prove MCP Events discovery/subscription/callback behavior after composition before moving current production-shaped paths. No framework refactor, dependency installation, or release is implied by this record.

References: [FastMCP providers and mount](https://github.com/PrefectHQ/fastmcp/blob/main/docs/servers/providers/overview.mdx), [FastMCP middleware boundaries](https://github.com/PrefectHQ/fastmcp/blob/main/docs/servers/middleware.mdx), [FastAPI routers](https://fastapi.tiangolo.com/tutorial/bigger-applications/), [FastAPI sub-apps](https://fastapi.tiangolo.com/advanced/sub-applications/), [Typer command groups](https://typer.tiangolo.com/tutorial/subcommands/add-typer/).
## Local smoke prerequisite

FastMCP, FastAPI and Typer are absent from the Relay interpreter and dependency manifest. Start with one prefixed FastAPI read-only operation after an optional pin is approved. Use an owner-scoped subscription count from the existing service and take the verified principal through the parent dependency. Test two distinct owners, a denied unauthenticated request, and import with no server startup.

The dependency-free boundary test runs with `python -m tools.composition_boundary_fixture`. It authenticates two synthetic owners and calls the existing read-only subscription service with the verified principal. Authentication, owner, source and expiry isolation passed. Framework imports, prefix routing and parent lifespan integration remain a separate smoke test.
