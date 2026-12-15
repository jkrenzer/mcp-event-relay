"""Separate broker/client fixture with temporary synthetic credentials only."""
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory

from .optional_transport_fixture import fixture_tls

FIXTURE = Path("/fixture")
HOST, PORT = "127.0.0.1", 8883
TOPIC = "fixture/state"


def material():
    if any(FIXTURE.iterdir()):
        raise SystemExit("fixture volume is not empty; clean up this test project first")
    with TemporaryDirectory(prefix="mqtt-ca-") as directory:
        path = Path(directory)
        fixture_tls(path)
        for name in ("ca.pem", "leaf.pem", "leaf.key"):
            target = FIXTURE / name
            shutil.copyfile(path / name, target)
            # The broker UID differs from the fixture generator. These test
            # files exist only in the project volume, mounted read-only.
            target.chmod(0o444)
    (FIXTURE / "acl").write_text(
        "user relay-subscriber\ntopic read fixture/state\n"
        "user fixture-publisher\ntopic write fixture/state\ntopic write fixture/other\n",
        encoding="ascii",
    )
    (FIXTURE / "mosquitto.conf").write_text(
        "listener 8883 127.0.0.1\nallow_anonymous false\n"
        "certfile /fixture/leaf.pem\nkeyfile /fixture/leaf.key\ntls_version tlsv1.2\n"
        "password_file /tmp/fixture.pass\nacl_file /fixture/acl\npersistence false\n"
        "max_packet_size 2304\nlog_dest stdout\n",
        encoding="ascii",
    )
    print("PASS: generated only synthetic broker TLS and ACL material")


def install_and_test():
    assert sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 14)
    with TemporaryDirectory(prefix="mqtt-client-") as directory:
        venv = Path(directory) / "venv"
        subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True, timeout=30)
        py = str(venv / "bin" / "python")
        subprocess.run([py, "-m", "pip", "--isolated", "install", "--no-index",
                        "--no-deps", "--only-binary=:all:", "--require-hashes", "--no-cache-dir",
                        "--find-links", "/wheelhouse", "-r", "/relay/requirements-mqtt-linux-amd64.txt"],
                       check=True, timeout=25)
        subprocess.run([py, "-m", "tools.mqtt_wire_fixture", "wire"], check=True, timeout=25)


def wire():
    from importlib.metadata import version
    import json
    from time import monotonic, sleep

    import paho.mqtt.client as mqtt

    from event_relay.core import Rejected
    from event_relay.source_mqtt import MQTTSource
    from event_relay.sources import SourceRegistry
    from event_relay.transport_mqtt import open_mqtt_subscription

    assert version("paho-mqtt") == "2.1.0"
    tls = ssl.create_default_context(cafile=str(FIXTURE / "ca.pem"))

    def subscriber(password="synthetic-subscriber", *, context=tls):
        return open_mqtt_subscription(HOST, PORT, (TOPIC,), client_id="relay-fixture",
                                      username="relay-subscriber", password=password,
                                      tls_context=context)

    # Establish the expected rejected-CONNACK result, allowing only for the
    # broker's bounded startup race.
    deadline = monotonic() + 5
    while True:
        try:
            unexpected = subscriber("invalid-fixture-password")
        except ConnectionRefusedError:
            if monotonic() >= deadline:
                raise
            sleep(0.1)
        except Rejected as exc:
            assert exc.status == 401
            break
        else:
            unexpected.close()
            raise AssertionError("broker accepted invalid fixture password")
    try:
        unexpected = subscriber(context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
    except ssl.SSLCertVerificationError:
        pass
    else:
        unexpected.close()
        raise AssertionError("broker certificate accepted without the fixture CA")

    connected, published = [], {}
    publisher = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="fixture-publisher",
                            protocol=mqtt.MQTTv5, reconnect_on_failure=False)
    publisher.tls_set_context(tls)
    publisher.username_pw_set("fixture-publisher", "synthetic-publisher")
    publisher.connect_timeout = 2
    publisher.on_connect = lambda _c, _u, _f, reason, _p: connected.append(not reason.is_failure)
    publisher.on_publish = lambda _c, _u, mid, reason, _p: published.__setitem__(mid, reason)
    registry = SourceRegistry()
    registry.register("fixture-owner", "mqtt", MQTTSource([TOPIC]))
    receipts = []

    def wait(predicate):
        deadline = monotonic() + 2
        while not predicate():
            remaining = deadline - monotonic()
            if remaining <= 0 or publisher.loop(timeout=remaining) != mqtt.MQTT_ERR_SUCCESS:
                raise TimeoutError("fixture publisher did not receive an acknowledgment")

    payload = json.dumps({"id": "fixture-publisher-1", "timestamp": "2026-12-14T00:00:00Z",
                          "payload": {"state": "done"}})

    def send(topic, *, retain=False, permitted=True):
        info = publisher.publish(topic, payload, qos=1, retain=retain)
        assert info.rc == mqtt.MQTT_ERR_SUCCESS
        wait(lambda: info.mid in published)
        assert published.pop(info.mid).is_failure == (not permitted)

    def receive(subscription):
        raw = subscription.read()
        assert raw is not None
        result = registry.ingest("fixture-owner", "mqtt", raw, receipts.append)
        subscription.acknowledge()
        return result

    try:
        assert publisher.connect(HOST, PORT, keepalive=15) == mqtt.MQTT_ERR_SUCCESS
        wait(lambda: bool(connected))
        assert connected == [True]
        send("fixture/blocked", permitted=False)
        send(TOPIC, retain=True)
        subscription = subscriber()
        try:
            send("fixture/other")
            assert subscription.read() is None  # retained delivery is ignored
            assert subscription.read() is None  # other topic is never subscribed
            send(TOPIC)
            assert receive(subscription) == 202
        finally:
            subscription.close()
        subsequent = subscriber()
        try:
            assert subsequent.read() is None  # retained delivery after reconnect
            send(TOPIC)
            assert receive(subsequent) == 200
        finally:
            subsequent.close()
        assert len(receipts) == 1
        assert receipts[0]["producer"]["payload"] == {"topic": TOPIC, "payload": {"state": "done"}}
    finally:
        registry.close()
        publisher.disconnect()
        publisher.loop(timeout=0)
    print("PASS: real MQTT 5 TLS, rejected auth, exact topic, retained filter, receipt, reconnect, dedup and unsubscribe")


if __name__ == "__main__":
    {"material": material, "verify": install_and_test, "wire": wire}[sys.argv[1]]()
