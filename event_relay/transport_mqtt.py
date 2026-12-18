"""Opt-in Paho MQTT 5 subscriber. One caller owns the network pump."""
from collections import deque
import logging
import re
import time
from threading import get_ident

from .core import MAX_BODY, Rejected, NAME
from .source_mqtt import BrokerMessage, MQTTSubscription, exact_topics
from .transport_ha import verified_tls

MAX_QUEUE = 8
MAX_PACKET = 2304
LOG = logging.getLogger("relay")


def _log_topic(value):
    if type(value) is not str:
        return "unknown"
    return "".join(char if char.isascii() and 33 <= ord(char) <= 126 else "?"
                   for char in value[:128]) or "unknown"


class PahoPort:
    def __init__(self, client, success):
        self._client = client
        self._success = success
        self._thread = get_ident()
        self._ready = False
        self._connect_result = None
        self._auth_rejected = False
        self._expected = None
        self._grants = None
        self._unsubscribed = False
        self._failed = False
        self._closed = False
        self._topics = ()
        self._messages = deque()
        client.on_connect = self._on_connect
        client.on_disconnect = self._on_disconnect
        client.on_subscribe = self._on_subscribe
        client.on_unsubscribe = self._on_unsubscribe
        client.on_message = self._on_message

    def _owner(self):
        if get_ident() != self._thread:
            raise RuntimeError("MQTT transport requires one caller thread")

    def _on_connect(self, _client, _userdata, _flags, reason, _properties):
        self._connect_result = not reason.is_failure
        self._auth_rejected = reason.is_failure and reason.value in (0x86, 0x87)

    def _on_disconnect(self, *_):
        self._failed = True

    def _on_subscribe(self, _client, _userdata, mid, reasons, _properties):
        if self._expected == ("subscribe", mid):
            self._grants = tuple(reason.value for reason in reasons)
            self._ready = self._grants == (1,) * len(self._topics)

    def _on_unsubscribe(self, _client, _userdata, mid, reasons, _properties):
        if self._expected == ("unsubscribe", mid):
            self._unsubscribed = True
            if len(reasons) != len(self._topics) or any(reason.is_failure for reason in reasons):
                self._failed = True

    def _on_message(self, _client, _userdata, message):
        reason = None
        if not self._ready or message.topic not in self._topics:
            reason = "unexpected_topic_or_not_ready"
        elif len(message.payload) > MAX_BODY or len(self._messages) >= MAX_QUEUE or message.qos != 1:
            reason = "message_limit_or_qos"
        if LOG.isEnabledFor(logging.DEBUG):
            payload_size = len(message.payload) if type(message.payload) is bytes else -1
            LOG.debug("[MQTT] incoming message topic=%s bytes=%s retained=%s qos=%s queued=%s reason=%s",
                      _log_topic(message.topic), payload_size, bool(message.retain),
                      message.qos if type(message.qos) is int else "unknown",
                      reason is None, reason or "none")
        if reason == "unexpected_topic_or_not_ready":
            self._failed = True
            return
        if reason is not None:
            self._failed = True
            return
        self._messages.append(BrokerMessage(
            message.topic, message.payload, bool(message.retain),
            lambda mid=message.mid: self._ack(mid),
        ))

    def _ack(self, mid):
        self._owner()
        if self._closed or self._failed or self._client.ack(mid, 1) != self._success:
            raise OSError("MQTT acknowledgment failed")

    def _wait(self, predicate, timeout):
        self._owner()
        deadline = time.monotonic() + timeout
        while not predicate():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("MQTT operation timed out")
            if self._failed or self._closed or self._client.loop(timeout=remaining) != self._success:
                raise OSError("MQTT transport closed")
        if self._failed or self._closed:
            raise OSError("MQTT transport closed")

    def connected(self, timeout):
        try:
            self._wait(lambda: self._connect_result is not None, timeout)
        except OSError:
            if self._auth_rejected:
                raise Rejected(401) from None
            raise
        if self._connect_result is not True:
            if self._auth_rejected:
                raise Rejected(401)
            raise OSError("MQTT connection refused")

    def subscribe(self, topics, *, qos, timeout):
        self._owner()
        if self._closed or self._expected is not None or self._topics:
            raise RuntimeError("MQTT subscription state is invalid")
        self._topics = exact_topics(topics)
        result, mid = self._client.subscribe([(topic, qos) for topic in self._topics])
        if result != self._success:
            raise OSError("MQTT subscribe failed")
        self._expected = ("subscribe", mid)
        try:
            self._wait(lambda: self._grants is not None, timeout)
            self._ready = self._grants == (1,) * len(self._topics)
            return self._grants
        finally:
            self._expected = None

    def receive(self, *, timeout):
        self._wait(lambda: bool(self._messages), timeout)
        return self._messages.popleft()

    def unsubscribe(self, topics, *, timeout):
        self._owner()
        if self._closed or self._failed or not self._ready:
            return
        if tuple(topics) != self._topics or self._expected is not None:
            raise RuntimeError("MQTT unsubscribe scope mismatch")
        result, mid = self._client.unsubscribe(list(topics))
        if result != self._success:
            raise OSError("MQTT unsubscribe failed")
        self._expected = ("unsubscribe", mid)
        try:
            self._wait(lambda: self._unsubscribed, timeout)
        finally:
            self._expected = None

    def disconnect(self):
        self._owner()
        if self._closed:
            return
        self._closed = True
        self._messages.clear()
        try:
            self._client.disconnect()
            self._client.loop(timeout=0)
        finally:
            sock = self._client.socket()
            if sock is not None:
                sock.close()


def open_mqtt_subscription(host, port, topics, *, client_id, username, password,
                           tls_context=None, mqtt=None):
    """Use one approved TLS broker and an explicitly scoped exact topic list."""
    if (type(host) is not str or len(host) > 253
            or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", host)
            or type(port) is not int or not 1 <= port <= 65535
            or type(client_id) is not str or not NAME.fullmatch(client_id)
            or any(type(value) is not str or not 1 <= len(value) <= 256
                   or "\x00" in value for value in (username, password))):
        raise ValueError("invalid approved MQTT configuration")
    topics = exact_topics(topics)
    tls = verified_tls(tls_context)
    if mqtt is None:
        import paho.mqtt.client as mqtt

    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id,
                         protocol=mqtt.MQTTv5, reconnect_on_failure=False, manual_ack=True)
    port_adapter = PahoPort(client, mqtt.MQTT_ERR_SUCCESS)
    try:
        client.connect_timeout = 2
        client.tls_set_context(tls)
        client.username_pw_set(username, password)
        props = mqtt.Properties(mqtt.PacketTypes.CONNECT)
        props.MaximumPacketSize = MAX_PACKET
        props.ReceiveMaximum = MAX_QUEUE
        props.SessionExpiryInterval = 0
        if client.connect(host, port, keepalive=15, clean_start=True,
                          properties=props) != mqtt.MQTT_ERR_SUCCESS:
            raise OSError("MQTT connection failed")
        port_adapter.connected(1)
        return MQTTSubscription(port_adapter, topics)
    except (OSError, EOFError, ValueError, Rejected):
        port_adapter.disconnect()
        raise
