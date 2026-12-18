"""Exercise the Forwarder against a pinned Home Assistant Core runtime."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "custom_components"))

from homeassistant.core import Context, HomeAssistant, State, callback

from event_relay_forwarder.payload import parse_rules, project_event
from event_relay_forwarder.runtime import EventForwarder


async def main() -> None:
    state = State("sensor.fixture", "ready", {
        "device_class": "enum", "api_key": "synthetic-secret",
    })
    state_rules = parse_rules(
        "state_changed: entity_id,new_state.state,new_state.attributes.device_class",
    )["state_changed"]
    _identity, body = project_event(
        "state_changed",
        {"entity_id": "sensor.fixture", "new_state": state},
        datetime.now(timezone.utc), "fixture-context", state_rules,
    )
    projected = json.loads(body)
    assert projected["type"] == "ha.event"
    assert projected["payload"]["event_type"] == "state_changed"
    assert projected["payload"]["data"]["new_state"] == {
        "state": "ready", "attributes": {"device_class": "enum"},
    }
    assert "synthetic-secret" not in body.decode()

    # Core exposes State.attributes as a ReadOnlyDict, not a plain dict. Verify
    # selecting the bounded map itself works, with sensitive keys removed.
    attribute_rules = parse_rules("state_changed: new_state.attributes")[
        "state_changed"]
    _identity, attribute_body = project_event(
        "state_changed", {"new_state": state}, datetime.now(timezone.utc),
        "fixture-context", attribute_rules,
    )
    attributes = json.loads(attribute_body)["payload"]["data"]["new_state"]["attributes"]
    assert attributes == {"device_class": "enum"}
    assert "synthetic-secret" not in attribute_body.decode()

    sent = []

    def sender(_target, event_body, _secret, identity):
        sent.append((identity, json.loads(event_body)))

    async def executor(function, *args):
        return function(*args)

    with tempfile.TemporaryDirectory(prefix="relay-ha-core-") as config_dir:
        hass = HomeAssistant(config_dir)
        forwarder = EventForwarder(
            source="homeassistant",
            target_url="http://local-event-relay:8766/webhooks/homeassistant",
            secret=b"k" * 32,
            rules=parse_rules("relay_test: value"),
            sender=sender,
            executor=executor,
            create_task=asyncio.create_task,
        )
        await forwarder.async_start(hass.bus, callback)
        hass.bus.async_fire("relay_test", {"value": "synthetic", "prompt": "unselected"},
                            context=Context())
        await forwarder._queue.join()
        await forwarder.async_stop()
        assert len(sent) == 1
        packet = sent[0][1]
        assert packet["type"] == "ha.event"
        assert packet["payload"] == {"event_type": "relay_test", "data": {"value": "synthetic"}}
        assert "unselected" not in json.dumps(packet)

    print("PASS Home Assistant Core State projection and actual event-bus forwarding")


if __name__ == "__main__":
    asyncio.run(main())
