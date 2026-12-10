"""Local analyst authentication for CEHpoint.

Required environment variables:
  SOC_USERNAME
  SOC_PASSWORD_SALT   (hex-encoded random salt)
  SOC_PASSWORD_HASH   (hex-encoded PBKDF2-HMAC-SHA256 digest)
  SOC_SESSION_SECRET  (random secret, at least 32 characters)
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import time

PBKDF2_ITERATIONS = 310_000
SESSION_TTL_SECONDS = 8 * 60 * 60


def _config(name: str) -> str:
    value = os.getenv(name, "")
    if not value:
        raise RuntimeError(f"Required environment variable is missing: {name}")
    return value


def verify_password(username: str, password: str) -> bool:
    configured_username = _config("SOC_USERNAME")
    salt = bytes.fromhex(_config("SOC_PASSWORD_SALT"))
    expected = bytes.fromhex(_config("SOC_PASSWORD_HASH"))

    username_ok = hmac.compare_digest(
        username.encode("utf-8"),
        configured_username.encode("utf-8")
    )
    candidate = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS
    )
    password_ok = hmac.compare_digest(candidate, expected)
    return username_ok and password_ok


def _sign(payload: bytes) -> str:
    secret = _config("SOC_SESSION_SECRET").encode("utf-8")
    signature = hmac.new(secret, payload, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(payload).decode().rstrip("=") + "." + \
        base64.urlsafe_b64encode(signature).decode().rstrip("=")


def create_session(username: str) -> str:
    payload = json.dumps({
        "sub": username,
        "exp": int(time.time()) + SESSION_TTL_SECONDS,
        "nonce": secrets.token_urlsafe(16)
    }, separators=(",", ":")).encode("utf-8")
    return _sign(payload)


def get_session_user(token: str | None) -> str | None:
    if not token or "." not in token:
        return None
    try:
        encoded_payload, encoded_signature = token.split(".", 1)
        payload = base64.urlsafe_b64decode(
            encoded_payload + "=" * (-len(encoded_payload) % 4)
        )
        signature = base64.urlsafe_b64decode(
            encoded_signature + "=" * (-len(encoded_signature) % 4)
        )
        secret = _config("SOC_SESSION_SECRET").encode("utf-8")
        expected = hmac.new(secret, payload, hashlib.sha256).digest()
        if not hmac.compare_digest(signature, expected):
            return None
        data = json.loads(payload)
        username = data.get("sub")
        if not isinstance(username, str) or int(data.get("exp", 0)) < int(time.time()):
            return None
        if not hmac.compare_digest(
            username.encode("utf-8"),
            _config("SOC_USERNAME").encode("utf-8")
        ):
            return None
        return username
    except (ValueError, TypeError, KeyError, json.JSONDecodeError, RuntimeError):
        return None
