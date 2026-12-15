"""Optional AuthPlane JWT verifier using one explicitly trusted RSA public key."""


class AuthPlaneTokenVerifier:
    def __init__(self, trusted_public_key_pem):
        import jwt
        from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
        from cryptography.hazmat.primitives.serialization import load_pem_public_key

        key = load_pem_public_key(trusted_public_key_pem)
        if not isinstance(key, RSAPublicKey) or not 2048 <= key.key_size <= 4096:
            raise ValueError("AuthPlane requires an RSA public key of 2048 to 4096 bits")
        self._key = key
        self._jwt = jwt

    def __call__(self, token, *, issuer, resource):
        try:
            claims = self._jwt.decode(
                token, self._key, algorithms=["RS256"], issuer=issuer, audience=resource,
                options={"require": ["iss", "aud", "sub", "scope", "iat", "exp"]},
            )
        except self._jwt.InvalidTokenError:
            raise ValueError("AuthPlane token verification failed") from None
        if claims["aud"] not in (resource, [resource]) or "cnf" in claims:
            raise ValueError("AuthPlane bearer token audience or confirmation is invalid")
        if "nbf" in claims and type(claims["nbf"]) is not int:
            raise ValueError("invalid AuthPlane token not-before timestamp")
        return claims
