"""Authenticated encryption at rest for user-managed external feed credentials.

Uses AES-256-GCM with context-bound associated data (AAD) so an encrypted secret
stored in SQLite cannot be decrypted from a bare database backup or transplanted
between ledgers or connections.

Key material is read from ``AL_SECRETS_KEY_FILE`` (preferred) or ``AL_SECRETS_KEY``.
Multiple newline-separated keys are supported for rotation: the first key encrypts
new values and any listed key can decrypt existing values.
"""

from __future__ import annotations

import base64
import binascii
import os
import secrets
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ENVELOPE_PREFIX = b"al-aesgcm-v1:"
_NONCE_BYTES = 12
_KEY_BYTES = 32


class SecretsKeyMissingError(RuntimeError):
    """Raised when no encryption key is configured (fail-closed)."""


class SecretDecryptionError(RuntimeError):
    """Raised when a stored secret cannot be decrypted or authenticated."""


def parse_secret_key(raw: str) -> bytes:
    """Parse one 32-byte key encoded as 64 hex chars or base64/urlsafe-base64."""
    text = (raw or "").strip()
    if not text:
        raise ValueError("Secret key must not be empty.")
    if len(text) == 64:
        try:
            key = bytes.fromhex(text)
            if len(key) == _KEY_BYTES:
                return key
        except ValueError:
            pass
    padded = text + ("=" * ((4 - len(text) % 4) % 4))
    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            key = decoder(padded.encode("ascii"))
            if len(key) == _KEY_BYTES:
                return key
        except (ValueError, binascii.Error):
            continue
    raise ValueError("Secret key must decode to exactly 32 bytes (64 hex chars or base64).")


def generate_secret_key() -> str:
    """Return a newly generated 32-byte key as 64 lowercase hex characters."""
    return secrets.token_hex(_KEY_BYTES)


def load_secret_keys(
    *,
    key_file: Path | str | None = None,
    key_env: str | None = None,
) -> tuple[bytes, ...]:
    """Load one or more 32-byte keys from ``AL_SECRETS_KEY_FILE`` or ``AL_SECRETS_KEY``.

    Raises ``SecretsKeyMissingError`` if no key is configured or readable.
    """
    raw_lines: list[str] = []
    file_path_str = (
        str(key_file).strip()
        if key_file is not None
        else os.environ.get("AL_SECRETS_KEY_FILE", "").strip()
    )
    if file_path_str:
        p = Path(file_path_str)
        try:
            if not p.is_file():
                raise SecretsKeyMissingError("Secrets key file does not exist.")
            content = p.read_text(encoding="utf-8")
        except OSError as exc:
            raise SecretsKeyMissingError("Secrets key file is unreadable.") from exc
        raw_lines = [line.strip() for line in content.splitlines() if line.strip() and not line.strip().startswith("#")]
    else:
        inline = key_env if key_env is not None else os.environ.get("AL_SECRETS_KEY", "")
        if inline and inline.strip():
            raw_lines = [
                line.strip()
                for line in inline.replace(",", "\n").splitlines()
                if line.strip() and not line.strip().startswith("#")
            ]

    if not raw_lines:
        raise SecretsKeyMissingError("No secrets encryption key configured (AL_SECRETS_KEY_FILE or AL_SECRETS_KEY).")

    keys: list[bytes] = []
    for line in raw_lines:
        try:
            keys.append(parse_secret_key(line))
        except ValueError as exc:
            raise SecretsKeyMissingError("Configured secrets encryption key is invalid.") from exc
    return tuple(keys)


def secrets_key_configured(
    *,
    key_file: Path | str | None = None,
    key_env: str | None = None,
) -> bool:
    """Return True iff a valid secrets encryption key is currently available."""
    try:
        return bool(load_secret_keys(key_file=key_file, key_env=key_env))
    except SecretsKeyMissingError:
        return False


def encrypt_secret(
    plaintext: str,
    *,
    aad: str,
    keys: tuple[bytes, ...] | None = None,
) -> bytes:
    """Encrypt ``plaintext`` with AES-256-GCM bound to ``aad``."""
    active_keys = keys if keys is not None else load_secret_keys()
    if not active_keys:
        raise SecretsKeyMissingError("No secrets encryption key configured.")
    nonce = os.urandom(_NONCE_BYTES)
    ct = AESGCM(active_keys[0]).encrypt(nonce, plaintext.encode("utf-8"), aad.encode("utf-8"))
    return ENVELOPE_PREFIX + nonce + ct


def decrypt_secret(
    blob: bytes,
    *,
    aad: str,
    keys: tuple[bytes, ...] | None = None,
) -> str:
    """Decrypt and authenticate an envelope produced by ``encrypt_secret``."""
    if not isinstance(blob, (bytes, bytearray)) or not bytes(blob).startswith(ENVELOPE_PREFIX):
        raise SecretDecryptionError("Unrecognized secret envelope.")
    payload = bytes(blob)[len(ENVELOPE_PREFIX) :]
    if len(payload) <= _NONCE_BYTES + 16:
        raise SecretDecryptionError("Truncated secret envelope.")
    nonce = payload[:_NONCE_BYTES]
    ciphertext = payload[_NONCE_BYTES:]
    active_keys = keys if keys is not None else load_secret_keys()
    if not active_keys:
        raise SecretsKeyMissingError("No secrets encryption key configured.")
    aad_bytes = aad.encode("utf-8")
    for key in active_keys:
        try:
            plain = AESGCM(key).decrypt(nonce, ciphertext, aad_bytes)
            return plain.decode("utf-8")
        except (InvalidTag, UnicodeDecodeError):
            continue
    raise SecretDecryptionError("Secret could not be decrypted with the configured key(s).")


def mask_secret_hint(secret: str) -> str:
    """Return a non-sensitive last-4 display hint (never revealing the secret)."""
    cleaned = (secret or "").strip()
    if len(cleaned) <= 4:
        return "••••"
    return f"••••{cleaned[-4:]}"
