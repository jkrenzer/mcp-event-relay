"""Discovery-only Relay process for the separately opted-in tunnel profile."""
from pathlib import Path
import secrets

from .private_runtime import private_runtime


def main():
    with Path("/run/secrets/relay_bearer").open("rb") as secret:
        bearer = secret.read(129).rstrip(b"\r\n")
    if not 32 <= len(bearer) <= 128 or any(not 33 <= byte <= 126 for byte in bearer):
        raise SystemExit("Invalid Relay bearer secret")
    with private_runtime(":memory:", bearer, secrets.token_bytes(32), port=8765) as (server, _):
        server.serve_forever()


if __name__ == "__main__":
    main()
