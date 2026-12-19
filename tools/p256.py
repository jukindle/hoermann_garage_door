"""ECDSA on NIST P-256 in plain Python, for the PC tools (bench, phone simulator).

Not for real keys: it is slow and takes no care to hide the private key from
timing measurements. Real keys live in the phones' hardware. The firmware does
not use this file; its signature check is lib/micro-ecc.
"""
import base64
import hashlib
import secrets

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)
SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
SIGNED_MSG_TAG = b"GARAGENTOR-CMD-1"
COMMANDS = {"open": 1, "close": 2}


def _add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    (x1, y1), (x2, y2) = p, q
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 - 3) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return x3, (lam * (x1 - x3) - y1) % P


def _mul(k, p):
    r = None
    while k:
        if k & 1:
            r = _add(r, p)
        p = _add(p, p)
        k >>= 1
    return r


def on_curve(point):
    x, y = point
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x - 3 * x + B)) % P == 0


def new_private_key():
    return secrets.randbelow(N - 1) + 1


def public_point(d):
    """64 bytes X || Y: the form the firmware stores."""
    x, y = _mul(d, G)
    return x.to_bytes(32, "big") + y.to_bytes(32, "big")


def public_spki_base64(d):
    """What a phone exports: base64 of the X.509 SubjectPublicKeyInfo."""
    return base64.b64encode(SPKI_PREFIX + b"\x04" + public_point(d)).decode()


def sign(d, message):
    """ECDSA with SHA-256. Returns 64 bytes r || s."""
    z = int.from_bytes(hashlib.sha256(message).digest(), "big")
    while True:
        k = secrets.randbelow(N - 1) + 1
        r = _mul(k, G)[0] % N
        s = pow(k, -1, N) * (z + r * d) % N
        if r and s:
            return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify(point, message, sig):
    if len(point) != 64 or len(sig) != 64:
        return False
    q = (int.from_bytes(point[:32], "big"), int.from_bytes(point[32:], "big"))
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if not on_curve(q) or not (0 < r < N and 0 < s < N):
        return False
    z = int.from_bytes(hashlib.sha256(message).digest(), "big")
    w = pow(s, -1, N)
    x = _add(_mul(z * w % N, G), _mul(r * w % N, q))
    return x is not None and x[0] % N == r


def signed_message(nonce, command, key_slot):
    """The bytes a phone signs: tag, nonce, command (1 open, 2 close), key slot."""
    assert len(nonce) == 16
    return SIGNED_MSG_TAG + bytes(nonce) + bytes([command, key_slot])


def sign_command(d, nonce, command, key_slot):
    return sign(d, signed_message(nonce, command, key_slot))
