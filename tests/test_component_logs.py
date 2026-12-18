from io import StringIO
import json
import unittest

from event_relay.component_logs import forward_component_logs


class ComponentLogTests(unittest.TestCase):
    def test_structured_helper_logs_are_prefixed_and_redacted(self):
        records = [
            {"time": "2026-12-18T10:00:00Z", "level": "INFO", "msg": "server started",
             "method": "POST", "status": 401, "duration_ms": 2.5,
             "request_id": "never-log-id", "client_secret": "never-log", "payload": "private"},
            {"level": "DEBUG", "msg": "access_token=token-value user=alice@example.invalid",
             "status": 401},
        ]
        stream = StringIO("\n".join(json.dumps(record) for record in records) + "\n")
        with self.assertLogs("relay", level="DEBUG") as output:
            forward_component_logs(stream, "AuthPlane")
        logs = "\n".join(output.output)
        self.assertIn("[AuthPlane]", logs)
        self.assertIn('"category":"lifecycle"', logs)
        self.assertIn('"method":"POST"', logs)
        self.assertIn('"status":401', logs)
        for value in ("server started", "never-log", "never-log-id", "private",
                      "token-value", "alice@example.invalid"):
            self.assertNotIn(value, logs)

    def test_unstructured_and_oversized_helper_logs_are_omitted(self):
        stream = StringIO("raw private helper output\n" + "x" * 9000 + "\n")
        malformed_int = '{"level":"INFO","msg":"request", "status":' + "9" * 5000 + "}\n"
        stream = StringIO("raw private helper output\n" + malformed_int
                          + "x" * 9000 + "\n"
                          + '{"level":"INFO","msg":"HTTP request complete","status":200}\n')
        with self.assertLogs("relay", level="DEBUG") as output:
            forward_component_logs(stream, "TunnelClient")
        logs = "\n".join(output.output)
        self.assertIn("[TunnelClient] helper log record omitted: invalid_json", logs)
        self.assertIn("[TunnelClient] helper log record omitted: size_limit", logs)
        self.assertIn('"status":200', logs)
        self.assertNotIn("raw private helper output", logs)
        self.assertNotIn("x" * 100, logs)


if __name__ == "__main__":
    unittest.main()
