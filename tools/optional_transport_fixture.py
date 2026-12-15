"""One real WSS fixture or installed-Paho API smoke, selected explicitly."""
from importlib.metadata import version
import json
from pathlib import Path
from queue import Queue
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch


def fixture_tls(path, subject_alt_name="IP:127.0.0.1"):
    (path / "leaf.ext").write_text(
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
        f"extendedKeyUsage=serverAuth\nsubjectAltName={subject_alt_name}\n"
        "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n", encoding="ascii",
    )
    commands = [
        ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=Relay Local Test CA", "-keyout", "ca.key", "-out", "ca.pem",
         "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash"],
        ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Relay Local Test",
         "-keyout", "leaf.key", "-out", "leaf.csr"],
        ["x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
         "-CAcreateserial", "-out", "leaf.pem", "-days", "1", "-extfile", "leaf.ext"],
    ]
    for command in commands:
        subprocess.run(["openssl", *command], cwd=path, check=True, capture_output=True, timeout=5)
    server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_tls.load_cert_chain(path / "leaf.pem", path / "leaf.key")
    client_tls = ssl.create_default_context(cafile=str(path / "ca.pem"))
    return server_tls, client_tls


def ha_fixture():
    from websockets.sync.server import serve

    from event_relay.source_ha import HomeAssistantSource
    from event_relay.transport_ha import open_ha_subscription

    assert version("websockets") == "16.0"
    outcomes = Queue()
    event = {"event_type": "state_changed", "time_fired": "2026-12-14T00:00:00Z",
             "context": {"id": "fixture"}, "data": {"entity_id": "sensor.fixture"}}

    def handle(connection):
        try:
            connection.send('{"type":"auth_required"}')
            auth = json.loads(connection.recv(timeout=2))
            if auth != {"type": "auth", "access_token": "fixture-token"}:
                connection.send('{"type":"auth_invalid"}')
                outcomes.put("rejected")
                return
            connection.send('{"type":"auth_ok"}')
            subscribe = json.loads(connection.recv(timeout=2))
            assert subscribe == {"type": "subscribe_events", "event_type": "state_changed", "id": 1}
            connection.send('{"type":"result","id":1,"success":true}')
            connection.send(json.dumps({"type": "event", "id": 99, "event": event}))
            connection.send(json.dumps({"type": "event", "id": 1, "event": event}))
            assert json.loads(connection.recv(timeout=2)) == {
                "type": "unsubscribe_events", "id": 2, "subscription": 1,
            }
            connection.send('{"type":"result","id":2,"success":true}')
            outcomes.put("accepted")
        except Exception as exc:
            outcomes.put(exc)
            raise

    from event_relay.core import Rejected

    with TemporaryDirectory(prefix="relay-ca-") as work:
        server_tls, client_tls = fixture_tls(Path(work))
        with serve(handle, "127.0.0.1", 0, ssl=server_tls, open_timeout=2, close_timeout=1) as server:
            worker = Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                port = server.socket.getsockname()[1]
                url = f"wss://127.0.0.1:{port}/api/websocket"
                for endpoint, trust in ((url, ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)),
                                        (f"wss://localhost:{port}/api/websocket", client_tls)):
                    try:
                        open_ha_subscription(endpoint, "fixture-token", tls_context=trust)
                    except ssl.SSLCertVerificationError:
                        pass
                    else:
                        raise AssertionError("invalid TLS peer accepted")
                try:
                    open_ha_subscription(url, "bad-fixture-token", tls_context=client_tls)
                except Rejected as exc:
                    assert exc.status == 401
                else:
                    raise AssertionError("invalid fixture credential accepted")
                assert outcomes.get(timeout=2) == "rejected"
                subscription = open_ha_subscription(url, "fixture-token", tls_context=client_tls)
                try:
                    assert subscription.read() is None
                    assert HomeAssistantSource(["sensor.fixture"]).decode(subscription.read()).data == event
                finally:
                    subscription.close()
                assert outcomes.get(timeout=2) == "accepted"
            finally:
                server.shutdown()
                worker.join(timeout=3)
    print("PASS: real websockets WSS trust, authentication, subscription, receipt and unsubscribe")


def mqtt_fixture():
    import paho.mqtt.client as mqtt

    from event_relay.transport_mqtt import open_mqtt_subscription

    assert version("paho-mqtt") == "2.1.0"
    seen = []

    def prevent_dial(client, host, port, *, keepalive, clean_start, properties):
        assert client.protocol == mqtt.MQTTv5
        assert client.connect_timeout == 2
        assert (host, port, keepalive, clean_start) == ("broker.example.invalid", 8883, 15, True)
        assert properties.MaximumPacketSize == 2304 and properties.ReceiveMaximum == 8
        assert properties.SessionExpiryInterval == 0
        seen.append("api-mapped")
        raise OSError("fixture stopped before socket connect")

    with patch.object(mqtt.Client, "connect", prevent_dial):
        try:
            open_mqtt_subscription("broker.example.invalid", 8883, ["fixture/state"],
                                   client_id="fixture", username="fake", password="fake")
        except OSError as exc:
            assert str(exc) == "fixture stopped before socket connect"
        else:
            raise AssertionError("expected pre-connect stop")
    assert seen == ["api-mapped"]
    print("PASS: real Paho import, MQTT 5 properties, TLS configuration and pre-connect cleanup")
    print("MQTT broker interoperability was not tested.")


if __name__ == "__main__":
    {"ha": ha_fixture, "mqtt": mqtt_fixture}[sys.argv[1]]()
