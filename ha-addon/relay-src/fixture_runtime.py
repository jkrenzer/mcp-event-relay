"""Compose the OAuth and source fixtures without opening any listeners."""
from contextlib import contextmanager, ExitStack
import re

from .mcp_test import EventEndpoint
from .oauth import OAuthResource
from .oauth_preflight import check_fixture, fixture_origin
from .sources import SourceRegistry, valid_id


@contextmanager
def compose_fixture(config, *, callback_transport=None, source_keys=None):
    """Only synthetic metadata and source selections are carried in config.

    Signing keys and the recording callback are separate injected fixtures.
    No URI in this composition is opened by the runtime.
    """
    if (type(config) is not dict or set(config) != {"oauth", "sources", "callback"}
            or type(config["sources"]) is not list or len(config["sources"]) > 8):
        raise ValueError("invalid runtime fixture configuration")
    fixture = config["oauth"]
    check_fixture(fixture)
    callback = config["callback"]
    if callback is not None:
        fixture_origin(callback)
        if callback_transport is None:
            raise ValueError("missing recording callback")
    elif callback_transport is not None:
        raise ValueError("callback not approved")
    keys = {} if source_keys is None else dict(source_keys)
    with ExitStack() as cleanup:
        registry = SourceRegistry()
        cleanup.callback(registry.close)
        names = set()
        for entry in config["sources"]:
            if (type(entry) is not dict or set(entry) != {"name", "kind", "select"}
                    or not valid_id(entry["name"]) or entry["name"] in names
                    or type(entry["select"]) is not list or not 1 <= len(entry["select"]) <= 16):
                raise ValueError("invalid or duplicate source configuration")
            name, kind, select = entry["name"], entry["kind"], entry["select"]
            if any(type(value) is not str for value in select) or (kind != "session_webhook" and len(set(select)) != len(select)):
                raise ValueError("invalid source selection")
            if kind == "ha":
                from .source_ha import HomeAssistantSource

                if any(not re.fullmatch(r"[a-z0-9_]{1,32}\.[a-z0-9_]{1,64}", value)
                       for value in select):
                    raise ValueError("invalid HA entity selection")
                adapter = HomeAssistantSource(select)
            elif kind == "ha_events":
                from .source_ha import HAEventAllowlist, HomeAssistantSource

                adapter = HomeAssistantSource(allowlist=HAEventAllowlist(select))
            elif kind == "mqtt":
                from .source_mqtt import MQTTSource

                adapter = MQTTSource(select)
            elif kind == "session_webhook":
                from .session_webhook import SessionCompletionWebhook

                if name not in keys or len(select) != 2:
                    raise ValueError("missing fixture signer or package/session binding")
                package, session = select
                adapter = SessionCompletionWebhook(keys.pop(name), package=package, session=session)
            elif kind == "webhook":
                from .source_webhook import WebhookSource

                if name not in keys or not all(valid_id(value) for value in select):
                    raise ValueError("missing fixture signer or invalid event selection")
                adapter = WebhookSource(keys.pop(name), select)
            else:
                raise ValueError("unsupported source kind")
            registry.register("fixture-owner", name, adapter)
            names.add(name)
        if keys:
            raise ValueError("unused fixture signing key")
        # A no-source fixture can discover session.finished, but only
        # explicitly registered names can subscribe or receive source data.
        claims = dict(fixture["claims"])
        oauth = OAuthResource(issuer=fixture["issuer"], resource=fixture["resource"],
                              metadata_url=fixture["metadata_url"],
                              owners={"fixture-owner": names},
                              introspect=lambda token: claims if token == "synthetic-fixture" else {})
        endpoint = EventEndpoint(":memory:", oauth=oauth, approved_url=callback,
                                 callback_transport=callback_transport)
        cleanup.callback(endpoint.db.close)
        yield endpoint, registry


def fixture_webhook_handler(endpoint, registry, principal, name):
    """Bind the owner-approved fixture source to the internal event sink."""
    from .source_webhook import WebhookSource
    from .webhook_ingress import handler_for_webhook

    adapter = registry.owner_source(principal, name)
    if not isinstance(adapter, WebhookSource):
        raise ValueError("fixture source is not a webhook")
    return handler_for_webhook(registry, adapter, owner=principal.owner, source=name,
                               deliver=lambda event: endpoint.receive_source(principal.owner, event))
