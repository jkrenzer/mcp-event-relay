"""Opt-in RFC 7662 client for a preapproved issuer. No automatic discovery."""
import base64
from urllib.parse import quote_plus, urlencode

from .callback_policy import CallbackPolicy
from .core import Rejected, load_object
from .oauth import https_url
from .private_runtime import BoundedResolver, send_https


def check_provider(metadata, issuer, *, mode, approved_origins):
    """Review supplied discovery metadata offline and return exact endpoints."""
    origin = https_url(issuer).netloc
    if type(metadata) is not dict or metadata.get("issuer") != issuer:
        raise ValueError("issuer metadata mismatch")
    if mode not in ("cimd", "dcr", "provided"):
        raise ValueError("unknown OAuth client registration mode")

    def contains(key, entry):
        values = metadata.get(key)
        return type(values) is list and entry in values

    if (not contains("code_challenge_methods_supported", "S256")
            or not contains("response_types_supported", "code")
            or not contains("token_endpoint_auth_methods_supported", "none" if mode == "cimd"
                            else "client_secret_basic")):
        raise ValueError("provider does not advertise required OAuth support")
    if mode == "cimd" and metadata.get("client_id_metadata_document_supported") is not True:
        raise ValueError("provider does not advertise CIMD")
    fields = ["authorization_endpoint", "token_endpoint", "introspection_endpoint"]
    if mode == "dcr":
        fields.append("registration_endpoint")
    if not contains("introspection_endpoint_auth_methods_supported", "client_secret_basic"):
        raise ValueError("provider does not advertise introspection client authentication")
    result = {}
    for field in fields:
        url = metadata.get(field)
        host = https_url(url).netloc
        if host != origin and f"https://{host}" not in approved_origins:
            raise ValueError("provider endpoint is on an unapproved origin")
        result[field] = url
    return result


class IntrospectionClient:
    def __init__(self, approved_url, client_id, client_secret, *, resolve=None, send=None):
        https_url(approved_url)
        for value in (client_id, client_secret):
            if type(value) is not str or not 1 <= len(value) <= 256:
                raise ValueError("invalid private introspection credential")
        basic = f"{quote_plus(client_id)}:{quote_plus(client_secret)}".encode("ascii")
        self._authorization = "Basic " + base64.b64encode(basic).decode("ascii")
        self._url = approved_url
        self._post = CallbackPolicy(approved_url, resolve=resolve or BoundedResolver(),
                                    send=send or send_https)

    def __call__(self, token):
        body = urlencode({"token": token, "token_type_hint": "access_token"}).encode("ascii")
        _, response = self._post(self._url, body, {
            "Authorization": self._authorization,
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        })
        try:
            return load_object(response)
        except Rejected:
            raise OSError("invalid introspection response") from None
