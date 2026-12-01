#!/usr/bin/env python3
"""Sign the command-line assertion vectors in `signing::poster_cli::verify`'s
tests with an implementation that isn't agentkit's (Python `cryptography`).

The message is WebAuthn's `authenticatorData || clientDataHash`: the
authenticator data for RP ID `subliminal.technology` with UP set and counter
7, and the client data hash of `signing::poster_cli`'s vector request for a
post (`7ac59ec4…`, pinned in that module's tests). It prints two P-256 keys,
one with an even y and one with an odd y, each with a signature in DER with
`s` low and the same signature with `s` high (n - s), and an Ed25519 key and
signature.

ECDSA here draws a random nonce, so each run prints different signatures;
any run's are valid. The ones in the tests came from `cryptography` 41.0.7.

    python3 tools/poster_cli_vectors.py
"""

import hashlib

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
RP_ID = b"subliminal.technology"
CLIENT_DATA_HASH = bytes.fromhex(
    "7ac59ec42b0642a7cd7d23fd7fd1fe695be3fa30b7cea95808193b2d6618e417"
)

auth_data = hashlib.sha256(RP_ID).digest() + bytes([0x01]) + (7).to_bytes(4, "big")
message = auth_data + CLIENT_DATA_HASH
print("authenticator data", auth_data.hex())

for parity in (0, 1):
    d = 1
    while True:
        key = ec.derive_private_key(d * 0x1000003 + 12345, ec.SECP256R1())
        point = key.public_key().public_numbers()
        if point.y % 2 == parity:
            break
        d += 1
    r, s = decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA256())))
    low, high = min(s, N - s), max(s, N - s)
    print("y is", "odd" if parity else "even")
    print("  x     ", point.x.to_bytes(32, "big").hex())
    print("  y     ", point.y.to_bytes(32, "big").hex())
    print("  low s ", encode_dss_signature(r, low).hex())
    print("  high s", encode_dss_signature(r, high).hex())

ed = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
raw = ed.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw
)
print("ed25519 key", raw.hex())
print("ed25519 signature", ed.sign(message).hex())
