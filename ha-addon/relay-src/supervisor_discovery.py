"""Parse the narrow Supervisor discovery response used for cleanup."""
import re

_UUID_HEX = re.compile(r"[0-9a-f]{32}\Z", re.ASCII)


def discovery_uuid(response):
    if (type(response) is not dict or response.get("result") != "ok"
            or type(response.get("data")) is not dict):
        raise ValueError("invalid Supervisor discovery response")
    identity = response["data"].get("uuid")
    if type(identity) is not str or not _UUID_HEX.fullmatch(identity):
        raise ValueError("invalid Supervisor discovery identity")
    return identity
