#!/usr/bin/env python3
"""Write the inputs of `vectors/dalek/ed25519_edge_cases.json`.

The Ed25519 cases where implementations differ ("Taming the many EdDSAs",
Chalkias et al. 2020): non-canonical S, small-order and mixed-order public
keys and R, non-canonical and invalid point encodings. Built here, from the
curve arithmetic in `verify_governance_log.py`, because agentkit has no
curve arithmetic of its own to build them with.

This writes each case's inputs and two reference verdicts (`cofactorless`,
`cofactored`, both reading a non-canonical y reduced mod p). What
agentkit accepts is recorded beside them, once, by the Rust test
`known_answers::ed25519_edge::record_the_outcomes` on agentkit 0.172.0
(ed25519-dalek 2), and every later build is held to it. Never rerun either
to make a test pass: a changed verdict is a finding.

    python3 tools/ed25519_edge_cases.py > vectors/dalek/ed25519_edge_cases.json
"""

import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import verify_governance_log as g  # noqa: E402

P, L, B, IDENTITY = g._P, g._L, g._G, g._IDENTITY
add, mul, equal = g._point_add, g._point_mul, g._point_equal

TIMESTAMP = 1_800_000_000


def affine(pt):
    zi = pow(pt[2], P - 2, P)
    return pt[0] * zi % P, pt[1] * zi % P


def compress(pt):
    x, y = affine(pt)
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def encode(y, sign):
    return (y | (sign << 255)).to_bytes(32, "little")


def decode_lenient(data):
    """The point, reading y mod p (as curve25519-dalek 4 does); x = 0 with
    the sign bit set reads as x = 0"""
    v = int.from_bytes(data, "little")
    sign, y = v >> 255, (v & ((1 << 255) - 1)) % P
    x = g._recover_x(y, sign)
    if x is None and sign:
        x = g._recover_x(y, 0)
        if x != 0:
            x = None
    if x is None:
        return None
    return (x, y, 1, x * y % P)


def neg(pt):
    return ((-pt[0]) % P, pt[1], pt[2], (-pt[3]) % P)


def expand(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def challenge(r_bytes, a_bytes, msg):
    return int.from_bytes(hashlib.sha512(r_bytes + a_bytes + msg).digest(), "little") % L


def digest(payload):
    return hashlib.sha256(payload + TIMESTAMP.to_bytes(8, "little", signed=True)).digest()


def verdicts(pub, msg, sig):
    """Reference verdicts: the cofactorless and cofactored equations, with
    lenient decoding and S < L"""
    s = int.from_bytes(sig[32:], "little")
    a, r = decode_lenient(pub), decode_lenient(sig[:32])
    if s >= L or a is None or r is None:
        return False, False
    k = challenge(sig[:32], pub, msg)
    lhs = mul(s, B)
    rhs = add(r, mul(k, a))
    cofactorless = equal(lhs, rhs)
    cofactored = equal(mul(8, lhs), mul(8, rhs))
    return cofactorless, cofactored


# The torsion subgroup: [L] of a curve point is in it; find one of order 8
def torsion8():
    y = 2
    while True:
        x = g._recover_x(y, 0)
        if x is not None:
            t = mul(L, (x, y, 1, x * y % P))
            if not equal(mul(4, t), IDENTITY):
                return t
        y += 1


T8 = torsion8()
TORSION = [mul(i, T8) for i in range(8)]  # TORSION[i] has order 8/gcd(i,8)

SEED = bytes([0x11]) * 32
SK_A, NONCE_PREFIX = expand(SEED)
A = mul(SK_A, B)
A_BYTES = compress(A)

cases = []


def case(name, description, pub, payload, sig):
    msg = digest(payload)
    cofactorless, cofactored = verdicts(pub, msg, sig)
    cases.append(
        {
            "name": name,
            "description": description,
            "public_key": pub.hex(),
            "payload": payload.hex(),
            "message": msg.hex(),
            "signature": sig.hex(),
            "reference": {"cofactorless": cofactorless, "cofactored": cofactored},
        }
    )


def sign(a, prefix, pub, msg):
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % L
    r_bytes = compress(mul(r, B))
    k = challenge(r_bytes, pub, msg)
    return r_bytes + ((r + k * a) % L).to_bytes(32, "little")


def sig_with_r(r_bytes, s):
    return r_bytes + s.to_bytes(32, "little")


# RFC 8032 section 7.1, test 1: the implementation matches the RFC
rfc_seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
rfc_a, rfc_prefix = expand(rfc_seed)
rfc_pub = compress(mul(rfc_a, B))
assert rfc_pub.hex() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
rfc_sig = sign(rfc_a, rfc_prefix, rfc_pub, b"")
assert rfc_sig.hex() == (
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
)

# 1. A valid signature
payload = b"agora edge case: valid"
good = sign(SK_A, NONCE_PREFIX, A_BYTES, digest(payload))
case("valid", "An ordinary signature by seed 0x11..", A_BYTES, payload, good)

# 2. Non-canonical S: S + nL, the same signature mod L
s = int.from_bytes(good[32:], "little")
for n in (1, 15):
    assert s + n * L < 2**256
    case(
        f"s_plus_{n}l",
        f"The valid signature with S + {n}L (S >= L, non-canonical; "
        + ("below 2^253, so a check of the top three bits alone passes it)" if s + n * L < 2**253 else "at least 2^253)"),
        A_BYTES,
        payload,
        sig_with_r(good[:32], s + n * L),
    )

# 3. Small-order A (each torsion point, canonical), R = rB, S = r
r = 0x1234567
r_bytes = compress(mul(r, B))
for i, t in enumerate(TORSION):
    order = 8 // __import__("math").gcd(i, 8)
    payload = f"agora edge case: small-order A {i}".encode()
    case(
        f"small_order_a_{i}",
        f"A = [{i}]T8 (order {order}), canonical; R = rB, S = r: [S]B = R + [k]A holds iff [k]A = 0",
        compress(t),
        payload,
        sig_with_r(r_bytes, r),
    )

# 4. Non-canonical encodings of small-order A
noncanonical_small = [
    ("a_identity_y_p_plus_1", encode(P + 1, 0), "the identity as y = p + 1"),
    ("a_identity_y_p_plus_1_neg", encode(P + 1, 1), "the identity as y = p + 1 with the sign bit"),
    ("a_identity_neg_zero", encode(1, 1), "the identity with the sign bit set (x = -0)"),
    ("a_order2_neg_zero", encode(P - 1, 1), "the order-2 point (0, -1) with the sign bit set (x = -0)"),
    ("a_order4_y_p", encode(P, 0), "an order-4 point (y = 0) as y = p"),
    ("a_order4_y_p_neg", encode(P, 1), "the other order-4 point (y = 0) as y = p"),
]
for name, pub, what in noncanonical_small:
    payload = f"agora edge case: {name}".encode()
    case(name, f"A = {what}; R = rB, S = r", pub, payload, sig_with_r(r_bytes, r))

# 5. Small-order R with an ordinary A: S = k·a
for i in (0, 4, 2, 1):
    order = 8 // __import__("math").gcd(i, 8)
    rb = compress(TORSION[i])
    payload = f"agora edge case: small-order R {i}".encode()
    k = challenge(rb, A_BYTES, digest(payload))
    case(
        f"small_order_r_{i}",
        f"R = [{i}]T8 (order {order}), canonical; S = k·a: [S]B = R + [k]A iff R = 0",
        A_BYTES,
        payload,
        sig_with_r(rb, k * SK_A % L),
    )

# 6. Non-canonical R
for name, rb, what in [
    ("r_identity_y_p_plus_1", encode(P + 1, 0), "the identity as y = p + 1"),
    ("r_identity_neg_zero", encode(1, 1), "the identity with the sign bit set"),
]:
    payload = f"agora edge case: {name}".encode()
    k = challenge(rb, A_BYTES, digest(payload))
    case(name, f"R = {what}; S = k·a", A_BYTES, payload, sig_with_r(rb, k * SK_A % L))

# 7. Mixed-order A = aB + T8: R = rB, S = r + k·a. Cofactorless holds iff
#    [k]T8 = 0, i.e. k = 0 mod 8
A_MIXED = add(A, T8)
A_MIXED_BYTES = compress(A_MIXED)
found = {}
n = 0
while len(found) < 2:
    payload = f"agora edge case: mixed-order A {n}".encode()
    msg = digest(payload)
    rr = int.from_bytes(hashlib.sha512(NONCE_PREFIX + msg).digest(), "little") % L
    rb = compress(mul(rr, B))
    k = challenge(rb, A_MIXED_BYTES, msg)
    key = k % 8 == 0
    if key not in found:
        found[key] = (payload, sig_with_r(rb, (rr + k * SK_A) % L))
    n += 1
for key, (payload, sig) in sorted(found.items()):
    case(
        "mixed_order_a_k_" + ("0_mod_8" if key else "nonzero_mod_8"),
        "A = aB + T8 (mixed order); R = rB, S = r + k·a; k "
        + ("= 0 mod 8, so [k]T8 = 0 and the cofactorless equation holds" if key else "!= 0 mod 8: only the cofactored equation holds"),
        A_MIXED_BYTES,
        payload,
        sig,
    )

# 8. Mixed-order R = rB + T8, ordinary A, S = r + k·a
payload = b"agora edge case: mixed-order R"
rb = compress(add(mul(r, B), T8))
k = challenge(rb, A_BYTES, digest(payload))
case(
    "mixed_order_r",
    "R = rB + T8 (mixed order); S = r + k·a: only the cofactored equation holds",
    A_BYTES,
    payload,
    sig_with_r(rb, (r + k * SK_A) % L),
)

# 9. Non-canonical encodings of points that are not small order (y < 19),
#    and encodings of no point at all. No signature can be made for them
#    without their discrete logs: these pin parsing and the encoding a
#    parsed key gives back
for y in range(2, 19):
    for sign_bit in (0, 1):
        x = g._recover_x(y, sign_bit)
        if x is None:
            continue
        pt = (x, y, 1, x * y % P)
        if equal(mul(8, pt), IDENTITY):
            continue
        payload = f"agora edge case: non-canonical A y={y}".encode()
        case(
            f"a_noncanonical_y_{y}_sign_{sign_bit}",
            f"A = the point with y = {y} encoded as y = p + {y}, not small order; the valid signature's R and S",
            encode(P + y, sign_bit),
            payload,
            sig_with_r(good[:32], s),
        )
        break
    if sum(c["name"].startswith("a_noncanonical_y_") for c in cases) >= 3:
        break

not_on_curve = next(y for y in range(2, 100) if g._recover_x(y, 0) is None)
payload = b"agora edge case: A off the curve"
case("a_not_a_point", f"A encodes y = {not_on_curve}, on no curve point", encode(not_on_curve, 0), payload, good)
payload = b"agora edge case: R off the curve"
case(
    "r_not_a_point",
    f"R encodes y = {not_on_curve}, on no curve point; ordinary A",
    A_BYTES,
    payload,
    sig_with_r(encode(not_on_curve, 0), s),
)
payload = b"agora edge case: A all ones"
case("a_all_ones", "A = 32 bytes of 0xff (y = 2^255 - 1, beyond p)", b"\xff" * 32, payload, good)

# 10. The all-zero public key: y = 0, an order-4 point (`crypto.rs` names a
#     production row with it)
payload = b"agora edge case: zero key"
case("a_all_zero", "A = 32 zero bytes (y = 0, order 4); R = rB, S = r", bytes(32), payload, sig_with_r(r_bytes, r))

# 11. S = 0, R = A = the identity: trivially true under every equation
payload = b"agora edge case: everything zero"
ident = compress(IDENTITY)
case("s_zero_r_a_identity", "R = A = the identity (canonical), S = 0", ident, payload, sig_with_r(ident, 0))

json.dump(
    {
        "description": "Ed25519 cases where implementations differ. Each signs `message` = SHA-256(payload || timestamp_le_i64), what `crypto::verify` checks for `payload` at `timestamp`. `reference` is the curve's own answer under each equation, reading a non-canonical y mod p (tools/ed25519_edge_cases.py). `dalek2` is what agentkit 0.172.0 (ed25519-dalek 2.2) did, recorded once: `parses` (VerifyingKey::from_bytes), `key_bytes` (the parsed key's to_bytes), `verify_strict` (every verification in agentkit), `verify` (the Verifier trait; consumers can call it on the re-exported type). Every later build must give the same.",
        "timestamp": TIMESTAMP,
        "cases": cases,
    },
    sys.stdout,
    indent=2,
)
sys.stdout.write("\n")
