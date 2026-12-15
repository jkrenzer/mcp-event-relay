"""Verify OAuth metadata and rejection over trusted loopback TLS."""
from http.client import HTTPSConnection
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread

from event_relay.oauth_tunnel_discovery import DiscoveryOAuth, LOCAL_ORIGIN, METADATA
from event_relay.private_runtime import private_runtime
from .optional_transport_fixture import fixture_tls

RESOURCE = "https://relay.fixture.invalid/mcp"
ISSUER = "https://issuer.fixture.invalid"


def main():
    for resource, issuer, origin in ((RESOURCE, ISSUER, ISSUER),
                                     ("", ISSUER, ISSUER),
                                     ("https://relay.example.org/mcp", "", ISSUER)):
        try:
            DiscoveryOAuth(resource=resource, issuer=issuer, issuer_origin=origin)
        except ValueError:
            pass
        else:
            raise AssertionError("invalid tunnel configuration accepted")
    oauth = DiscoveryOAuth(resource=RESOURCE, issuer=ISSUER, issuer_origin=ISSUER, fixture=True)
    with TemporaryDirectory() as work, private_runtime(":memory:", None, b"k" * 32, oauth=oauth) as (server, _):
        tls, trusted = fixture_tls(Path(work), "IP:127.0.0.1")
        server.socket = tls.wrap_socket(server.socket, server_side=True)

        def request(method, path, headers=None):
            worker = Thread(target=server.handle_request)
            worker.start()
            connection = HTTPSConnection("127.0.0.1", server.server_port, context=trusted, timeout=3)
            try:
                connection.request(method, path, headers=headers or {})
                with connection.getresponse() as response:
                    return response.status, response.getheader("WWW-Authenticate"), response.read()
            finally:
                connection.close()
                worker.join(timeout=3)
                assert not worker.is_alive()

        status, _, body = request("GET", METADATA + "/mcp")
        assert status == 200 and json.loads(body) == {
            "resource": RESOURCE, "authorization_servers": [ISSUER],
            "scopes_supported": ["relay:events"], "bearer_methods_supported": ["header"],
        }
        for headers in ({}, {"Authorization": "Bearer synthetic"}):
            status, challenge, body = request("POST", "/mcp", headers)
            assert status == 401 and not body
            assert challenge == f'Bearer resource_metadata="{LOCAL_ORIGIN}{METADATA}/mcp", scope="relay:events"'
        assert request("GET", "/oauth/token")[0] == 404
    print("PASS trusted loopback TLS discovery metadata, OAuth challenge and fail-closed authorization")


if __name__ == "__main__":
    main()
