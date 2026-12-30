"""
Post-quantum agreement of WireGuard pre-shared keys.

The other end of client/internal/pq, where the reasoning is written down. In
short: a pre-shared key sent over HTTPS is only as safe as that connection's
X25519, so it is agreed with ML-KEM-768 (FIPS 203) instead. The client sends a
public key and gets a ciphertext, and nodes get the keys of their devices in a
box sealed the same way. `cryptography` does all the arithmetic.
"""
from __future__ import annotations

import base64
import hashlib
import json

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# The same strings as in client/internal/pq/pq.go.
LABEL_DEVICE = "0trust device psk v1"
LABEL_NODE = "0trust node psk box v1"
LABEL_ID = "0trust psk id v1"

EK_BYTES = 1184
# Base64 of that, and what a request field may hold.
EK_CHARS = 1580


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _derive(shared: bytes, info: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=info.encode()).derive(shared)


def parse_public(ek_b64: str) -> MLKEM768PublicKey:
    """The key, or ValueError. Used to refuse a bad one at the door."""
    try:
        raw = base64.b64decode(ek_b64, validate=True)
        if len(raw) != EK_BYTES:
            raise ValueError
        return MLKEM768PublicKey.from_public_bytes(raw)
    except Exception:
        raise ValueError("not an ML-KEM-768 public key") from None


def new_device_psk(ek_b64: str, pubkey: str) -> tuple[str, str]:
    """A new pre-shared key for a device, and the answer that lets it work out
    the same one."""
    shared, ct = parse_public(ek_b64).encapsulate()
    return _b64(_derive(shared, f"{LABEL_DEVICE} {pubkey}")), _b64(ct)


def key_id(psk: str) -> str:
    return _b64(hashlib.sha256(f"{LABEL_ID} {psk}".encode()).digest()[:16])


def seal_for_node(ek_b64: str, psks: dict[str, str]) -> dict[str, str]:
    """Pre-shared keys by device public key, readable by one node only."""
    shared, ct = parse_public(ek_b64).encapsulate()
    # A zero nonce is right here: the key is used for this one box.
    box = AESGCM(_derive(shared, LABEL_NODE)).encrypt(
        bytes(12), json.dumps(psks).encode(), None)
    return {"psk_kem_ct": _b64(ct), "psk_box": _b64(box)}
