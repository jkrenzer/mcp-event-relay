"""Exercise the proposed read-only host boundary without a web framework."""
from contextlib import closing
import time
import unittest

from event_relay.core import Rejected
from event_relay.mcp_test import EventEndpoint
from event_relay.oauth import OAuthResource


class CompositionBoundaryFixture(unittest.TestCase):
    def test_parent_authentication_and_owner_scoped_read(self):
        issuer = "https://issuer.fixture.invalid"
        resource = "https://relay.fixture.invalid/mcp"
        now = int(time.time())
        claims = {
            "active": True, "iss": issuer, "aud": resource, "scope": "relay:events",
            "iat": now, "exp": now + 60,
        }
        subjects = {"fixture-one": "owner-one", "fixture-two": "owner-two"}
        oauth = OAuthResource(
            issuer=issuer, resource=resource,
            metadata_url="https://relay.fixture.invalid/.well-known/oauth-protected-resource/mcp",
            owners={"owner-one": {"shared"}, "owner-two": {"shared"}},
            introspect=lambda token: claims | {"sub": subjects[token]} if token in subjects else {},
        )
        endpoint = EventEndpoint(":memory:", oauth=oauth)
        with closing(endpoint.db) as db:
            db.executemany(
                "INSERT INTO subscriptions (id,source,expires,owner) VALUES (?,?,?,?)",
                [("a", "shared", now + 60, "owner-one"),
                 ("b", "shared", now + 60, "owner-two"),
                 ("c", "private", now + 60, "owner-one"),
                 ("d", "shared", now - 60, "owner-one")],
            )
            # Model the parent boundary without binding a socket or adding a dependency.
            def read_ids(auth_headers):
                principal = oauth.authenticate(auth_headers)
                return [entry["id"] for entry in endpoint.list_subscriptions(principal)]

            self.assertEqual(read_ids(["Bearer fixture-one"]), ["a"])
            self.assertEqual(read_ids(["Bearer fixture-two"]), ["b"])
            with self.assertRaises(Rejected):
                read_ids([])
            with self.assertRaises(Rejected):
                read_ids(["Bearer unknown"])


if __name__ == "__main__":
    unittest.main()
