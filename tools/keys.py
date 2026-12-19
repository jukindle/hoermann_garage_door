#!/usr/bin/env python3
"""Public keys of the phones that may open and close the door.

    tools/keys.py add NAME KEY     add a phone, prints its slot number
    tools/keys.py remove SLOT      empty a slot (the other slots keep their number)
    tools/keys.py list
    tools/keys.py generate         rewrite the header from authorized_keys.txt

KEY is what the phone app shows: the public key as base64 of its X.509
SubjectPublicKeyInfo (124 characters, starts with "MFkw"). A .pem or .der file
with the same content works too.

The list lives in authorized_keys.txt (one line per slot: slot, name, key). Each
change rewrites include/authorized_keys.h, which is compiled into the firmware.
Neither file is in git. Public keys are not secret; whoever can change the
header and flash the Pico decides who opens the door.

After a change: build and flash the Pico (tools/flash.sh release). The phone
needs its slot number.

Needs no extra Python packages.
"""
import base64
import binascii
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
LIST = ROOT / "authorized_keys.txt"
HEADER = ROOT / "include" / "authorized_keys.h"
MAX_SLOTS = 8

# DER of SubjectPublicKeyInfo { id-ecPublicKey, prime256v1 } up to the point.
SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B


def die(msg):
    sys.exit(f"error: {msg}")


def point_from_key(text):
    """Returns the 64 bytes X||Y of a P-256 public key given in any accepted form."""
    path = pathlib.Path(text)
    raw = None
    if len(text) < 200 and path.is_file():
        data = path.read_bytes()
        if data.lstrip().startswith(b"-----BEGIN"):
            lines = [ln for ln in data.decode("ascii").splitlines() if ln and not ln.startswith("-----")]
            raw = base64.b64decode("".join(lines))
        else:
            raw = data
    else:
        compact = "".join(text.split())
        try:
            raw = base64.b64decode(compact, validate=True)
        except (binascii.Error, ValueError):
            die("the key is neither a file nor valid base64")
    if len(raw) != len(SPKI_PREFIX) + 65 or not raw.startswith(SPKI_PREFIX) or raw[len(SPKI_PREFIX)] != 4:
        die("not a P-256 public key (expected 91 bytes of SubjectPublicKeyInfo for prime256v1; "
            "base64 of it starts with 'MFkw')")
    point = raw[len(SPKI_PREFIX) + 1:]
    x = int.from_bytes(point[:32], "big")
    y = int.from_bytes(point[32:], "big")
    if x >= P or y >= P or (y * y - (x * x * x - 3 * x + B)) % P != 0:
        die("the point is not on the curve P-256")
    return point


def spki_base64(point):
    return base64.b64encode(SPKI_PREFIX + b"\x04" + point).decode()


def load():
    """{slot: (name, point)}"""
    slots = {}
    if not LIST.exists():
        return slots
    for n, line in enumerate(LIST.read_text().splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 3 or not parts[0].isdigit():
            die(f"{LIST.name} line {n}: expected 'slot name key'")
        slot = int(parts[0])
        if slot >= MAX_SLOTS or slot in slots:
            die(f"{LIST.name} line {n}: slot {slot} is out of range or used twice")
        slots[slot] = (parts[1], point_from_key(parts[2]))
    return slots


def save(slots):
    lines = ["# slot name key (base64 SubjectPublicKeyInfo). Edited by tools/keys.py."]
    for slot in sorted(slots):
        name, point = slots[slot]
        lines.append(f"{slot} {name} {spki_base64(point)}")
    LIST.write_text("\n".join(lines) + "\n")
    write_header(slots)


def write_header(slots):
    count = max(slots) + 1 if slots else 0
    out = [
        "// Written by tools/keys.py from authorized_keys.txt. Do not edit.",
        "// Public keys (P-256, X || Y) of the phones that may move the door.",
        "#pragma once",
        "#include <stdint.h>",
        "",
        f"constexpr unsigned AUTH_KEY_COUNT = {count};",
        f"static const uint8_t AUTH_KEYS[{max(count, 1)}][64] = {{",
    ]
    for slot in range(max(count, 1)):
        name, point = slots.get(slot, ("(empty)", bytes(64)))
        out.append(f"    // slot {slot}: {name}")
        rows = [", ".join(f"0x{b:02x}" for b in point[i:i + 16]) for i in range(0, 64, 16)]
        out.append("    {" + ",\n     ".join(rows) + "},")
    out.append("};")
    HEADER.write_text("\n".join(out) + "\n")


def show(slots):
    if not slots:
        print("No keys. The firmware is read-only: every command is refused.")
        return
    for slot in sorted(slots):
        name, point = slots[slot]
        print(f"slot {slot}  {name:<16} {spki_base64(point)}")


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(__doc__)
        return
    cmd, args = argv[1], argv[2:]
    slots = load()
    if cmd == "list" and not args:
        show(slots)
    elif cmd == "generate" and not args:
        write_header(slots)
        print(f"Wrote {HEADER.relative_to(ROOT)} with {len(slots)} key(s).")
    elif cmd == "add" and len(args) == 2:
        name, key = args
        if not name.replace("-", "").replace("_", "").isalnum():
            die("the name may only contain letters, digits, '-' and '_'")
        point = point_from_key(key)
        for slot, (other, existing) in slots.items():
            if existing == point:
                die(f"this key is already in slot {slot} ({other})")
        free = [s for s in range(MAX_SLOTS) if s not in slots]
        if not free:
            die(f"all {MAX_SLOTS} slots are in use")
        slots[free[0]] = (name, point)
        save(slots)
        print(f"Added '{name}' in slot {free[0]}. Enter slot {free[0]} in the phone app, "
              "then build and flash the Pico.")
    elif cmd == "remove" and len(args) == 1 and args[0].isdigit():
        slot = int(args[0])
        if slot not in slots:
            die(f"slot {slot} is empty")
        name = slots.pop(slot)[0]
        save(slots)
        print(f"Removed '{name}' from slot {slot}. Build and flash the Pico to make it effective.")
    else:
        die("unknown command, see --help")


if __name__ == "__main__":
    main(sys.argv)
