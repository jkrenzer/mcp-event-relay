import json
import unittest
from dataclasses import replace
from event_relay.core import MockReceiver, Relay, Rejected, encode, synthetic_event

TOKEN = b"synthetic-test-token-never-a-secret"


class CoreTests(unittest.TestCase):
    def setUp(self):
        self.receiver = MockReceiver()
        self.relay = Relay(TOKEN, self.receiver)
        self.event = synthetic_event("synthetic", "turn-1")

    def submit(self, event=None):
        return self.relay.intake(encode(event or self.event), TOKEN)

    def rejected(self, status, body, token=TOKEN):
        with self.assertRaises(Rejected) as caught:
            self.relay.intake(body, token)
        self.assertEqual(caught.exception.status, status)

    def test_outcomes_are_data(self):
        for outcome in ("success", "unknown", "cancelled", "failure"):
            self.submit(synthetic_event("synthetic", outcome, outcome))
        self.relay.tick(0)
        self.assertEqual({e.outcome for e in self.receiver.events.values()},
                         {"success", "unknown", "cancelled", "failure"})

    def test_stable_id_duplicate_and_conflict(self):
        self.assertEqual(self.event, synthetic_event("synthetic", "turn-1"))
        self.assertEqual(self.submit(), 202)
        self.assertEqual(self.submit(), 200)
        changed = synthetic_event("synthetic", "turn-1", "success")
        self.assertEqual(changed.event_id, self.event.event_id)
        self.rejected(409, encode(changed))
        self.relay.tick(0)
        self.assertEqual(self.submit(), 200)
        self.assertEqual(len(self.receiver.events), 1)

    def test_unauthorized_before_parse(self):
        self.rejected(401, b"invalid", b"wrong")
        self.rejected(401, b"invalid", TOKEN.decode())
        self.assertFalse(self.relay.records)

    def test_wire_type_encoding_and_outbound_limits(self):
        body = encode(self.event)
        self.rejected(400, body.decode())
        self.rejected(400, body.decode().encode("utf-16"))
        for event in (replace(self.event, turn_id="x" * 65),
                      replace(self.event, outcome=True)):
            with self.assertRaises(Rejected) as caught:
                encode(event)
            self.assertEqual(caught.exception.status, 400)

    def test_malformed_and_non_allowlisted(self):
        for body in (b"{", b"[]", b"null", b"\xff", b'{"x":1,"x":2}'):
            self.rejected(400, body)
        original = json.loads(encode(self.event))
        for field, value in (("command", "echo unsafe"), ("outcome", "approved"),
                             ("source", []), ("event_type", "other"),
                             ("event_id", "http://example.test")):
            self.rejected(400, json.dumps(original | {field: value}).encode())
        for field in original:
            self.rejected(400, json.dumps({k: v for k, v in original.items()
                                          if k != field}).encode())
        self.rejected(413, b" " * 2049)
        self.assertFalse(self.relay.records)

    def test_retry_backoff_then_success(self):
        self.receiver.failures = 2
        self.submit()
        record = self.relay.records[self.event.event_id]
        for now, attempts in ((0, 1), (0.5, 1), (1, 2), (2, 2), (3, 3)):
            self.relay.tick(now)
            self.assertEqual(record.attempts, attempts)
        self.assertEqual(record.state, "delivered")
        self.relay.tick(100)
        self.assertEqual(record.attempts, 3)

    def test_retry_exhausted_duplicate_does_not_restart(self):
        self.receiver.failures = 20
        self.submit()
        for now in (0, 1, 3, 100):
            self.relay.tick(now)
        record = self.relay.records[self.event.event_id]
        self.assertEqual((record.state, record.attempts), ("failed", 3))
        self.assertEqual(self.submit(), 200)
        self.relay.tick(200)
        self.assertEqual(record.attempts, 3)

    def test_capacity_preserves_dedup(self):
        self.relay = Relay(TOKEN, self.receiver, capacity=1)
        self.submit()
        self.relay.tick(0)
        self.rejected(503, encode(synthetic_event("synthetic", "other")))
        self.assertEqual(self.submit(), 200)

    def test_receiver_idempotent(self):
        self.receiver.receive(self.event)
        self.receiver.receive(self.event)
        self.assertEqual(len(self.receiver.events), 1)
        with self.assertRaises(ValueError):
            self.receiver.receive(synthetic_event("synthetic", "turn-1", "success"))


if __name__ == "__main__":
    unittest.main()
