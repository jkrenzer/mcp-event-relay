import unittest

from event_relay.tunnel_diagnostic import project, readiness


class TunnelDiagnosticTests(unittest.TestCase):
    def test_projection_only_emits_fixed_fields_and_values(self):
        self.assertEqual(project({
            "state": "failed", "reason_code": "private-token",
            "message": "sensitive endpoint", "details": {
                "discovery_complete": True, "recent_probes": [
                    {"status_code": 405, "method": "GET", "disposition": "fallback",
                     "response_request_id": "private-id", "probe_type": "www_authenticate"}
                ],
            },
        }), {"state": "failed", "reason_code": "unrecognized", "details": {
            "discovery_complete": True, "recent_probes": [
                {"status_code": 405, "method": "GET", "disposition": "fallback",
                 "probe_type": "www_authenticate"}
            ],
        }})
        self.assertEqual(readiness(b"mcp_probe_failed: sensitive suffix"), "mcp_probe_failed")
        self.assertEqual(readiness(b"oauth discovery failed: sensitive suffix"), "oauth_failed")
        self.assertEqual(readiness(b"failed: sensitive suffix"), "unrecognized")
