"""Synthetic owner workflow with a recording sink and no network."""
import base64
import hmac
import json

from event_relay.fixture_runtime import compose_fixture
from event_relay.oauth_preflight import example


def main():
    callback = "https://subscriber.example.invalid/fixture"
    signing_key = b"q" * 32
    records = []
    config = {"oauth": example(), "callback": callback, "sources": [
        {"name": "sample-mqtt", "kind": "mqtt", "select": ["fixture/status"]},
    ]}

    def recorder(destination, body, headers):
        assert destination == callback
        prefix = f'{headers["webhook-id"]}.{headers["webhook-timestamp"]}.'.encode()
        signature = base64.b64encode(hmac.digest(signing_key, prefix + body, "sha256")).decode()
        assert hmac.compare_digest(headers["webhook-signature"], "v1," + signature)
        document = json.loads(body)
        if document.get("type") == "verification":
            return 200, json.dumps({"challenge": document["challenge"]}).encode()
        records.append(document)
        return 204, b""

    def event(message_id):
        return json.dumps({"topic": "fixture/status", "id": message_id,
                           "timestamp": "2026-12-14T00:00:00Z",
                           "payload": {"state": "done", "token": "synthetic-omitted"}}).encode()

    with compose_fixture(config, callback_transport=recorder) as (endpoint, registry):
        principal = endpoint.oauth.authenticate(["Bearer synthetic-fixture"])
        subscription = endpoint.dispatch("events/subscribe", {
            "name": "relay.source.v1", "arguments": {"source": "sample-mqtt"},
            "delivery": {"mode": "webhook", "url": callback,
                         "secret": "whsec_" + base64.b64encode(signing_key).decode()},
        }, principal)
        sid = subscription["id"]
        assert endpoint.list_subscriptions(principal)[0]["context"] is None
        endpoint.set_subscription_context(principal, sid, "Review during the next session")
        assert endpoint.list_subscriptions(principal)[0]["context"] == "Review during the next session"
        def deliver(envelope):
            endpoint.receive_source(principal.owner, envelope)

        assert registry.ingest(principal.owner, "sample-mqtt", event("fixture-1"), deliver) == 202
        assert registry.ingest(principal.owner, "sample-mqtt", event("fixture-1"), deliver) == 200
        assert len(records) == 1
        record = records[0]
        assert record["eventId"] == record["data"]["id"]
        assert record["data"]["producer"]["payload"]["payload"] == {"state": "done"}
        assert record["data"]["subscription_context"] == {
            "author": "fixture-owner", "text": "Review during the next session",
        }
        endpoint.delete_subscription(principal, sid)
        assert endpoint.list_subscriptions(principal) == []
        registry.ingest(principal.owner, "sample-mqtt", event("fixture-2"), deliver)
        assert len(records) == 1
    print("PASS: synthetic owner create, list, context edit, signed receipt, dedup and delete")


if __name__ == "__main__":
    main()
