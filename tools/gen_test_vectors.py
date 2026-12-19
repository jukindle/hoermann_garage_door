#!/usr/bin/env python3
"""Writes test/test_auth/vectors.h: SHA-256 digests and command signatures made
by Python (hashlib, cryptography/OpenSSL), so the firmware's own code is checked
against an independent implementation.

The two key pairs are derived from fixed text, so the public keys are the same
on every run. They are test keys: never put them into authorized_keys.txt.

    python3 tools/gen_test_vectors.py        (needs the "cryptography" package)
"""
import base64
import hashlib
import pathlib

from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

OUT = pathlib.Path(__file__).resolve().parent.parent / "test" / "test_auth" / "vectors.h"
TAG = b"GARAGENTOR-CMD-1"
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def test_key(index):
    d = int.from_bytes(hashlib.sha256(b"garagentor test key %d" % index).digest(), "big") % (N - 1) + 1
    return ec.derive_private_key(d, ec.SECP256R1())


def c_array(data):
    return "{" + ", ".join(f"0x{b:02x}" for b in data) + "}"


def main():
    lines = ["// Written by tools/gen_test_vectors.py. Do not edit.", "#pragma once", "#include <stddef.h>",
             "#include <stdint.h>", ""]

    lines.append("struct ShaVector { size_t len; uint8_t digest[32]; };")
    lines.append("// message byte i = (i * 7 + 3) & 0xFF")
    lines.append("static const ShaVector SHA_VECTORS[] = {")
    for n in (0, 1, 3, 55, 56, 57, 63, 64, 65, 111, 119, 120, 127, 128, 129, 1000, 4097):
        msg = bytes((i * 7 + 3) & 0xFF for i in range(n))
        lines.append(f"    {{{n}, {c_array(hashlib.sha256(msg).digest())}}},")
    lines.append("};\n")

    keys = [test_key(0), test_key(1)]
    lines.append("// Test keys, X || Y. Derived from fixed text: for tests only.")
    lines.append("static const uint8_t VEC_PUB[2][64] = {")
    for k in keys:
        nums = k.public_key().public_numbers()
        lines.append(f"    {c_array(nums.x.to_bytes(32, 'big') + nums.y.to_bytes(32, 'big'))},")
    lines.append("};\n")

    lines.append("struct SigVector { uint8_t nonce[16]; uint8_t command; uint8_t key_slot; "
                 "uint8_t msg[34]; uint8_t sig[64]; uint8_t sig_high_s[64]; };")
    lines.append("// sig: by the key in key_slot. sig_high_s: the same with s replaced by n - s (also valid).")
    lines.append("static const SigVector SIG_VECTORS[] = {")
    cases = [(bytes(range(1, 17)), 1, 0), (bytes(range(1, 17)), 2, 0), (bytes(16), 1, 1),
             (bytes([0xFF] * 16), 2, 1), (hashlib.sha256(b"nonce").digest()[:16], 1, 0),
             (hashlib.sha256(b"nonce2").digest()[:16], 2, 1)]
    for nonce, command, slot in cases:
        msg = TAG + nonce + bytes([command, slot])
        r, s = decode_dss_signature(keys[slot].sign(msg, ec.ECDSA(hashes.SHA256())))
        if s > N // 2:
            s = N - s
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        high = r.to_bytes(32, "big") + (N - s).to_bytes(32, "big")
        lines.append(f"    {{{c_array(nonce)}, {command}, {slot},\n     {c_array(msg)},\n     {c_array(sig)},\n"
                     f"     {c_array(high)}}},")
    lines.append("};")
    OUT.write_text("\n".join(lines) + "\n")

    print(f"Wrote {OUT}")
    for i, k in enumerate(keys):
        spki = k.public_key().public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)
        print(f"test key {i} public (base64 SPKI): {base64.b64encode(spki).decode()}")


if __name__ == "__main__":
    main()
