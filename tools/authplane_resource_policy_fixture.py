"""Exercise the guarded HTTP handler with an in-memory upstream double."""
from io import BytesIO
import unittest
from unittest.mock import patch
from urllib.parse import urlencode

from .authplane_resource_policy import RELAY_RESOURCE, StrictResourceProxy


class ResourcePolicyFixture(unittest.TestCase):
    def forward(self, method, target, body=b"", content_type="application/x-www-form-urlencoded"):
        with patch("tools.authplane_loopback_fixture.HTTPConnection") as connector:
            response = connector.return_value.getresponse.return_value
            response.status = 200
            response.read.return_value = b"fixture"
            response.getheaders.return_value = []
            handler = StrictResourceProxy.__new__(StrictResourceProxy)
            headers = (f"{method} {target} HTTP/1.1\r\nHost: localhost\r\n"
                       f"Content-Type: {content_type}\r\nContent-Length: {len(body)}\r\n\r\n")
            handler.rfile = BytesIO(headers.encode() + body)
            handler.wfile = BytesIO()
            handler.client_address = ("127.0.0.1", 0)
            handler.handle_one_request()
            result = int(handler.wfile.getvalue().split()[1])
            if result == 200:
                connector.assert_called_once()
                self.assertEqual(connector.return_value.request.call_args.args[:3],
                                 (method, target, body))
            else:
                connector.assert_not_called()
            return result

    def test_exact_authorize_and_token_requests_are_forwarded_unchanged(self):
        authorize = urlencode({"response_type": "code", "resource": RELAY_RESOURCE,
                               "code_challenge_method": "S256", "code_challenge": "fixture",
                               "state": "opaque+value"})
        token = urlencode({"grant_type": "authorization_code", "resource": RELAY_RESOURCE,
                           "code": "fixture", "code_verifier": "fixture"}).encode()
        self.assertEqual(self.forward("GET", "/oauth/authorize?" + authorize), 200)
        self.assertEqual(self.forward("POST", "/oauth/token", token), 200)

    def test_resource_rejections_never_open_upstream(self):
        encoded = urlencode({"resource": RELAY_RESOURCE})
        foreign = urlencode({"resource": "https://other.fixture.invalid/mcp"})
        for params in ("", "resource=", foreign, encoded + "&" + encoded,
                       encoded + "&" + foreign, encoded + "&%72esource=", "resource=%ZZ",
                       "resource=%FF", encoded + "&request_uri=fixture"):
            with self.subTest(params=params):
                query = "&" + params if params else ""
                self.assertEqual(self.forward("GET", "/oauth/authorize?response_type=code" + query), 400)
                token = ("grant_type=authorization_code" + query).encode()
                self.assertEqual(self.forward("POST", "/oauth/token", token), 400)

    def test_method_and_form_source_are_unambiguous(self):
        encoded = urlencode({"resource": RELAY_RESOURCE})
        token = ("grant_type=authorization_code&" + encoded).encode()
        self.assertEqual(self.forward("POST", "/oauth/token?" + encoded, token), 400)
        self.assertEqual(self.forward("POST", "/oauth/token", token, "application/json"), 400)
        self.assertEqual(self.forward("GET", "/oauth/token?" + encoded), 400)
        self.assertEqual(self.forward("POST", "/oauth/authorize?response_type=code&" + encoded), 400)


if __name__ == "__main__":
    unittest.main()
