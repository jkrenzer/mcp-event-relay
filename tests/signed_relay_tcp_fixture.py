"""Opt-in loopback TCP variant of the signed webhook to MCP owner smoke."""
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from http.server import HTTPServer
import unittest

from test_signed_relay_e2e import exercise


def loopback_request(handler, path, body, headers):
    with HTTPServer(("127.0.0.1", 0), handler) as server:
        server.timeout = 3

        def client():
            conn = HTTPConnection("127.0.0.1", server.server_port, timeout=3)
            try:
                conn.request("POST", path, body, {"Content-Type": "application/json"} | headers)
                with conn.getresponse() as response:
                    return response.status, response.read()
            finally:
                conn.close()

        with ThreadPoolExecutor(max_workers=1) as pool:
            result = pool.submit(client)
            server.handle_request()
            return result.result(timeout=3)


class SignedRelayTCPFixture(unittest.TestCase):
    def test_owner_lifecycle_over_tcp(self):
        exercise(self, loopback_request)
