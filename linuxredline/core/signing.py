"""Ed25519 signing keys and manifest signatures.

The private key never leaves the machine (default: ``$XDG_DATA_HOME/linuxredline/keys/manifest-signing.pem``, mode 0600).
Each evidence manifest embeds the matching public key, so a package can be verified on
another machine with nothing but the package itself and the manifest.
"""

from __future__ import annotations

from .i18n import t

import base64
import hashlib
import os
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key

ALGORITHM = "Ed25519"


def _private_key_pem(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _public_key_pem(public_key: Ed25519PublicKey) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def key_fingerprint(public_key: Ed25519PublicKey) -> str:
    """Stable SHA-256 fingerprint of the public key (SubjectPublicKeyInfo DER)."""
    der = public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


def load_or_create_signing_key(key_path: str | Path) -> tuple[Ed25519PrivateKey, str, str]:
    """Return ``(private_key, public_pem, fingerprint)``, generating the key on first use."""
    path = Path(key_path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.exists():
        if path.stat().st_size == 0:
            raise ValueError(t("Empty signing key: {path}", path=path))
        try:
            private_key = load_pem_private_key(path.read_bytes(), password=None)
        except (ValueError, TypeError) as exc:
            raise ValueError(t("Invalid signing key at {path}: {error}", path=path, error=exc)) from exc
        if not isinstance(private_key, Ed25519PrivateKey):
            raise ValueError(t("The key at {path} is not Ed25519.", path=path))
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    else:
        private_key = Ed25519PrivateKey.generate()
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(descriptor, _private_key_pem(private_key))
        finally:
            os.close(descriptor)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    public_key = private_key.public_key()
    public_pem = _public_key_pem(public_key).decode("ascii")
    return private_key, public_pem, key_fingerprint(public_key)


def sign_manifest(manifest_bytes: bytes, private_key: Ed25519PrivateKey) -> dict[str, Any]:
    """Sign the exact bytes of ``manifest.json`` and return the signature document."""
    public_key = private_key.public_key()
    return {
        "algorithm": ALGORITHM,
        "key_id": key_fingerprint(public_key),
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "signature": base64.b64encode(private_key.sign(manifest_bytes)).decode("ascii"),
    }


def verify_manifest_signature(
    manifest_bytes: bytes,
    signature: dict[str, Any],
    public_key_pem: str,
) -> tuple[bool, str | None]:
    """Verify a signature document against exact manifest bytes and a public key."""
    try:
        if signature.get("algorithm") != ALGORITHM:
            return False, f"Unsupported signature algorithm: {signature.get('algorithm')!r}"
        public_key = load_pem_public_key(public_key_pem.encode("utf-8"))
        if not isinstance(public_key, Ed25519PublicKey):
            return False, t("The manifest public key is not Ed25519.")
        expected_fingerprint = key_fingerprint(public_key)
        if signature.get("key_id") != expected_fingerprint:
            return False, t("The signature key_id does not match the manifest public key.")
        if signature.get("manifest_sha256") != hashlib.sha256(manifest_bytes).hexdigest():
            return False, t("The manifest hash does not match the signature.")
        signature_bytes = base64.b64decode(str(signature.get("signature", "")), validate=True)
        public_key.verify(signature_bytes, manifest_bytes)
        return True, None
    except Exception as exc:  # malformed base64, wrong key, invalid signature, ...
        return False, str(exc)


def public_key_pem(private_key: Ed25519PrivateKey) -> str:
    return _public_key_pem(private_key.public_key()).decode("ascii")