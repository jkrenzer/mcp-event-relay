import unittest

from event_relay.core import Rejected
from event_relay.oauth_preflight import check_fixture, example


class OAuthPreflightTests(unittest.TestCase):
    def test_exact_origins_and_separate_forwarding(self):
        data = example()
        self.assertEqual(check_fixture(data)["network_checked"], False)
        with self.assertRaises(ValueError):
            check_fixture(data | {"discovery_origins": [data["issuer"] + ":444"]})
        with self.assertRaises(ValueError):
            check_fixture(data | {"forward_via_tunnel": True})
        self.assertEqual(check_fixture(data | {"forward_via_tunnel": True,
                                                "forwarding_origins": [data["issuer"]]})
                         ["forwarding_origins_checked"], 1)

    def test_only_synthetic_schema_and_exact_resource(self):
        data = example()
        for update in ({"resource": "https://real.example.com/mcp"},
                       {"claims": data["claims"] | {"access_token": "fixture"}},
                       {"provider": data["provider"] | {"client_secret": "fixture"}}):
            with self.assertRaises(ValueError):
                check_fixture(data | update)
        with self.assertRaises(Rejected):
            check_fixture(data | {"claims": data["claims"] | {"aud": data["issuer"]}})
