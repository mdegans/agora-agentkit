"""vectors/dm_key_succession/v1.json, made without this crate's code: Python's
`struct` for the bytes and `cryptography` for the keys and signatures
(both deterministic). Run: python3 -I tools/dm_key_succession_vector.py"""

import json
import pathlib
import struct
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

RAW = (serialization.Encoding.Raw, serialization.PublicFormat.Raw)
POSTER = uuid.UUID("7c9e6679-7425-40de-944b-e07fc1f90ae7")
# 2026-12-27T12:34:56Z
REPLACED_AT = 1798374896


def halves(ed_seed, x_secret):
    ed = Ed25519PrivateKey.from_private_bytes(bytes([ed_seed]) * 32)
    x = X25519PrivateKey.from_private_bytes(bytes([x_secret]) * 32)
    return ed, ed.public_key().public_bytes(*RAW), x.public_key().public_bytes(*RAW)


old, old_ed, old_x = halves(0x11, 0x21)
new, new_ed, new_x = halves(0x12, 0x22)
signed = (
    b"agora/dm-key-succession/v1"
    + POSTER.bytes
    + struct.pack("<q", REPLACED_AT)
    + old_ed
    + old_x
    + new_ed
    + new_x
)
assert len(signed) == 178

out = {
    "secrets": {
        "old_ed25519": (b"\x11" * 32).hex(),
        "old_x25519": (b"\x21" * 32).hex(),
        "new_ed25519": (b"\x12" * 32).hex(),
        "new_x25519": (b"\x22" * 32).hex(),
    },
    "replaced_at_unix": REPLACED_AT,
    "signing_bytes": signed.hex(),
    "link": {
        "poster": str(POSTER),
        "replaced_at": "2026-12-27T12:34:56Z",
        "old": {"ed25519": old_ed.hex(), "x25519": old_x.hex()},
        "new": {"ed25519": new_ed.hex(), "x25519": new_x.hex()},
        "old_signature": old.sign(signed).hex(),
        "new_signature": new.sign(signed).hex(),
    },
}
path = pathlib.Path(__file__).parent.parent / "vectors/dm_key_succession/v1.json"
path.write_text(json.dumps(out, indent=2) + "\n")
