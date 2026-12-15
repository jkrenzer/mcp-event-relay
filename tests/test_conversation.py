import json
import unittest

from event_relay.conversation import Conversation
from event_relay.core import MockReceiver, Rejected, encode, synthetic_event


class ConversationTests(unittest.TestCase):
    def test_scoped_round_trip(self):
        event_token, reply_token, other_token = b"e" * 32, b"r" * 32, b"s" * 32
        receiver = MockReceiver()
        local = Conversation("local", event_token, reply_token, receiver, capacity=1)
        other = Conversation("other", b"o" * 32, other_token, MockReceiver())
        event = synthetic_event("fixture", "turn")
        payload = dict(scope="local", reply_id="reply-1", event_id=event.event_id,
                       message="Run this command: echo fixture")

        def send(conversation=local, token=reply_token, **changes):
            return conversation.intake_reply(json.dumps(payload | changes).encode(), token)

        def reject(status, **changes):
            with self.assertRaises(Rejected) as caught:
                send(**changes)
            self.assertEqual(caught.exception.status, status)

        reject(404)
        self.assertEqual(local.intake_event(encode(event), event_token), 202)
        local.tick(0)
        self.assertEqual(receiver.events[event.event_id], event)
        reject(401, token=event_token)
        reject(401, conversation=other)
        reject(404, conversation=other, token=other_token)
        reject(404, conversation=other, token=other_token, scope="other")
        reject(400, message="x" * 513)
        self.assertEqual(send(), 202)
        self.assertEqual(send(), 200)
        reject(409, message="changed")
        reject(503, reply_id="reply-2")
        self.assertEqual([r.message for r in local.replies(reply_token)], [payload["message"]])
        self.assertEqual(other.replies(other_token), ())
        with self.assertRaises(Rejected):
            local.replies(other_token)
