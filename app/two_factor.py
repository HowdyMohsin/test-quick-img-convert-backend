"""User TOTP 2FA (RFC 6238) with recovery codes (owner order 2026-12-05
04:26: RECOVERY CODES, NOT WebAuthn — no WebAuthn code exists here).

- The TOTP secret is stored ENCRYPTED (AES-GCM, key derived from
  APP_SECRET via ``app.security``; local AES-GCM fallback when the
  security module is unavailable), never plaintext.
- Exactly 3 recovery codes are issued at enable/regenerate time. Each
  is a long random string; only its SHA-256 hash is stored, single-use
  (``used_at`` set on consume; a used code never works again).
- The login challenge is stateless: after a correct password, login
  returns HTTP 202 with a short-lived HMAC-signed pending token
  (10 minutes). ``login-verify`` (TOTP) and ``recovery`` (recovery
  code) accept that token + code and create the session.

This module is deliberately independent of ``app.admin_auth`` (which
has its own admin TOTP): no shared state, no import cycle with
``app.auth``.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import struct
import time

from .deps import get_settings

TOTP_STEP_SECONDS = 30
TOTP_WINDOW = 1  # accept ±1 step for clock skew
RECOVERY_CODE_COUNT = 3
PENDING_TOKEN_TTL_SECONDS = 600  # 10 minutes
TOTP_ISSUER = "Quick IMG Convert"


# ---------------------------------------------------------------- TOTP

def generate_totp_secret() -> str:
    """A fresh base32 secret (160 bits, 32 chars, no padding)."""
    return base64.b32encode(os.urandom(20)).decode("ascii").rstrip("=")


def _totp_code(secret_b32: str, at: float | None = None) -> str:
    padded = secret_b32.upper() + "=" * (-len(secret_b32) % 8)
    key = base64.b32decode(padded)
    counter = int((time.time() if at is None else at) // TOTP_STEP_SECONDS)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % 1_000_000).zfill(6)


def verify_totp_code(secret_b32: str, code: str) -> bool:
    """True when ``code`` is a valid 6-digit TOTP code (±1 step)."""
    if not code or not isinstance(code, str):
        return False
    code = code.strip()
    if len(code) != 6 or not code.isdigit():
        return False
    try:
        now = time.time()
        for step_offset in range(-TOTP_WINDOW, TOTP_WINDOW + 1):
            if hmac.compare_digest(
                _totp_code(secret_b32, now + step_offset * TOTP_STEP_SECONDS),
                code,
            ):
                return True
    except Exception:  # noqa: BLE001 - a bad secret simply never verifies
        return False
    return False


def otpauth_url(secret_b32: str, email: str) -> str:
    """otpauth:// URL for the authenticator-app QR code."""
    from urllib.parse import quote

    label = quote(f"{TOTP_ISSUER}:{email}")
    return (
        f"otpauth://totp/{label}?secret={secret_b32}"
        f"&issuer={quote(TOTP_ISSUER)}&algorithm=SHA1&digits=6&period=30"
    )


# ---------------------------------------------------------------- secret encryption

def _app_secret() -> str:
    settings = get_settings()
    return settings.app_secret or settings.secret_key or ""


def encrypt_totp_secret(plaintext: str) -> str:
    """Encrypt a TOTP secret; returns a base64 blob. Never plaintext."""
    try:
        from .security import encrypt_config

        return encrypt_config(_app_secret(), plaintext)
    except Exception:
        pass
    # Local fallback: AES-GCM with a key derived from the app secret.
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key = hashlib.sha256(_app_secret().encode("utf-8")).digest()
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    return base64.urlsafe_b64encode(nonce + ct).decode("ascii")


def decrypt_totp_secret(blob: str) -> str:
    """Decrypt a blob produced by :func:`encrypt_totp_secret`."""
    try:
        from .security import decrypt_config

        return decrypt_config(_app_secret(), blob)
    except Exception:
        pass
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key = hashlib.sha256(_app_secret().encode("utf-8")).digest()
    raw = base64.urlsafe_b64decode(blob.encode("ascii"))
    nonce, ct = raw[:12], raw[12:]
    return AESGCM(key).decrypt(nonce, ct, None).decode("utf-8")


# ---------------------------------------------------------------- recovery codes

def generate_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> list[str]:
    """Long random recovery-code strings (32 chars each)."""
    return [secrets.token_urlsafe(24) for _ in range(count)]


def hash_recovery_code(code: str) -> str:
    """SHA-256 hex of a recovery code (only the hash is stored)."""
    return hashlib.sha256(code.strip().encode("utf-8")).hexdigest()


# ---------------------------------------------------------------- pending login token

def _pending_signing_key() -> bytes:
    return get_settings().secret.encode("utf-8")


def create_pending_token(user_id: str, remember_me: bool = False) -> str:
    """Short-lived signed token proving "password already verified".

    Payload ``user_id.expires.remember`` (base64url) + HMAC-SHA256
    signature. ``remember`` re-applies the login's remember-me choice
    when the second factor completes.
    """
    expires = int(time.time()) + PENDING_TOKEN_TTL_SECONDS
    payload = f"{user_id}.{expires}.{1 if remember_me else 0}".encode("utf-8")
    sig = hmac.new(_pending_signing_key(), payload, hashlib.sha256).digest()
    return (
        base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
        + "."
        + base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
    )


def verify_pending_token(token: str) -> tuple[str, bool] | None:
    """Return (user_id, remember_me) when the token is valid, else None."""
    try:
        payload_b64, sig_b64 = token.split(".", 1)
        payload = base64.urlsafe_b64decode(
            payload_b64 + "=" * (-len(payload_b64) % 4))
        sig = base64.urlsafe_b64decode(sig_b64 + "=" * (-len(sig_b64) % 4))
        expected = hmac.new(_pending_signing_key(), payload,
                            hashlib.sha256).digest()
        if not hmac.compare_digest(sig, expected):
            return None
        user_id, expires, remember = payload.decode("utf-8").rsplit(".", 2)
        if int(expires) < int(time.time()):
            return None
        return user_id, remember == "1"
    except Exception:  # noqa: BLE001 - any malformed token is invalid
        return None
