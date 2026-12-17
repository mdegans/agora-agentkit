"""Independent check (python3 tools/check_portal_bound_vector.py .; needs `cryptography`) of vectors/portal_message_bound (0x17, salted).

Recomputes from the files alone, sharing no code with agentkit: both
commitments, the canonical bytes, the challenge in clientDataJSON, the RP ID
hash and flags, and the ES256 signature with the pinned key's COSE x and y.
"""
import base64
import hashlib
import json
import sys
import uuid

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

root = sys.argv[1]
v = json.load(open(f"{root}/vectors/portal_message_bound/assertion.json"))
pinned = json.load(open(f"{root}/vectors/portal_message_bound/accepted_passkeys.json"))
proof = v["proof"]
a = proof["assertion"]
h = bytes.fromhex
sha = lambda b: hashlib.sha256(b).digest()

rsalt, bsalt = h(proof["salts"]["recipient"]), h(proof["salts"]["body"])
assert len(rsalt) == 32 and len(bsalt) == 32
rc = sha(b"agora/bound/recipient/v1\n" + rsalt + uuid.UUID(v["recipient"]).bytes)
bc = sha(b"agora/bound/body/v1\n" + bsalt + v["body"].encode("utf-8"))
canon = h(a["canonical"])
assert len(canon) == 97, len(canon)
assert canon[0] == 0x17
assert canon[17:33] == uuid.UUID(v["message"]).bytes
assert canon[33:65] == rc, "recipient commitment"
assert canon[65:97] == bc, "body commitment"
assert uuid.UUID(v["recipient"]).bytes not in canon, "raw recipient id in the bytes"

challenge = sha(b"agora/portal-approval/v1\n" + h(a["nonce"]) + canon)[:16]
client = h(a["client_data_json"])
cd = json.loads(client)
assert cd["type"] == "webauthn.get" and cd["origin"] in v["origins"]
assert cd["challenge"] == base64.urlsafe_b64encode(challenge).rstrip(b"=").decode()

auth = h(a["authenticator_data"])
assert auth[:32] == sha(v["rp_id"].encode())
assert auth[32] & 0x05 == 0x05, "UP and UV"

entry = next(p for p in pinned["passkeys"] if p["credential_id"] == a["credential_id"])
cose = h(entry["public_key"])
# ES256 COSE with both coordinates: ... -2: bstr(32) x, -3: bstr(32) y
x = cose[cose.index(b"\x21\x58\x20") + 3:][:32]
y = cose[cose.index(b"\x22\x58\x20") + 3:][:32]
key = ec.EllipticCurvePublicNumbers(
    int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()
).public_key()
key.verify(h(a["signature"]), auth + sha(client), ec.ECDSA(hashes.SHA256()))

# A wrong salt proves nothing
assert sha(b"agora/bound/recipient/v1\n" + bytes(32) + uuid.UUID(v["recipient"]).bytes) != rc
print("ok:", entry["label"], "| recipient", rc.hex()[:16], "| body", bc.hex()[:16], "| challenge", challenge.hex())
