import hashlib
import json
import unittest

from event_relay.completion import submit_completion
from event_relay.core import Relay, Rejected, encode


class CompletionTests(unittest.TestCase):
    def test_completion_reaches_subscriber_once_with_minimal_payload(self):
        received = []

        class Subscriber:
            def receive(self, event):
                received.append(json.loads(encode(event)))

        token = b"fixture-token-" * 3
        relay = Relay(token, Subscriber())
        metadata = dict(source="fixture", session_id="session-7",
                        timestamp="2026-12-13T14:54:00Z", outcome="unknown")
        with self.assertRaises(Rejected) as denied:
            submit_completion(relay, b"wrong", **metadata)
        self.assertEqual(denied.exception.status, 401)
        self.assertEqual(submit_completion(relay, token, **metadata), 202)
        self.assertEqual(submit_completion(relay, token, **metadata), 200)
        relay.tick(0)
        self.assertEqual(submit_completion(relay, token, **metadata), 200)
        relay.tick(1)
        expected_id = hashlib.sha256(b'["session.finished","fixture","session-7"]').hexdigest()
        self.assertEqual(received, [dict(metadata, event_type="session.finished",
                                         event_id=expected_id)])

        with self.assertRaises(Rejected) as conflict:
            submit_completion(relay, token, **(metadata | {"outcome": "success"}))
        self.assertEqual(conflict.exception.status, 409)
        with self.assertRaises(Rejected) as malformed:
            submit_completion(relay, token, **(metadata | {"timestamp": "2026-02-30T00:00:00Z"}))
        self.assertEqual(malformed.exception.status, 400)
