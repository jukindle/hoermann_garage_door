#!/usr/bin/env python3
"""A phone on the PC, and a stand-in for Home Assistant plus the Pico.

It does exactly what the Android app has to do (docs/phone-protocol.md) and is
meant for two things: trying the real installation before the app exists, and
giving the app something to talk to before the hardware is ready.

    tools/phone_sim.py keygen laptop
        Makes a software key (laptop.key, private) and prints the public key
        for "tools/keys.py add laptop <key>".

    tools/phone_sim.py open  --key laptop.key --slot 2 --url https://<id>.ui.nabu.casa
    tools/phone_sim.py close --key laptop.key --slot 2 --url http://homeassistant.local:8123
        The whole exchange against a real Home Assistant. The long-lived access
        token comes from --token or the environment variable HA_TOKEN.

    tools/phone_sim.py mock --slot 0=<public key> --slot 1=<public key> [--port 8123] [--token secret]
        A small HTTP server that answers the two calls like Home Assistant does,
        with the Pico's rules and a real signature check. The "door" needs 8 s
        to move. Point the app (or this script) at http://<this PC>:8123.

A key made here is a file on a PC. Use it for tests and remove its slot
afterwards (tools/keys.py remove); the phones keep theirs in hardware.

Needs no extra Python packages.
"""
import argparse
import base64
import json
import os
import secrets
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import p256

CHALLENGE_LIFETIME_S = 30


# ------------------------------------------------------------------ the phone
def keygen(name):
    path = name + ".key"
    if os.path.exists(path):
        sys.exit("%s exists already" % path)
    d = p256.new_private_key()
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        f.write("%064x\n" % d)
    print("Private key: %s (keep it on this PC)" % path)
    print("Public key:  %s" % p256.public_spki_base64(d))


def call(url, token, service, data):
    """One Home Assistant action with a response, over the REST API."""
    req = urllib.request.Request(
        "%s/api/services/esphome/%s?return_response" % (url.rstrip("/"), service),
        data=json.dumps(data).encode(),
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.load(r)["service_response"]
    except urllib.error.HTTPError as e:
        sys.exit("Home Assistant answered %d: %s" % (e.code, e.read().decode(errors="replace")[:300]))


def command(a):
    token = a.token or os.environ.get("HA_TOKEN")
    if not token:
        sys.exit("no token: use --token or set HA_TOKEN")
    with open(a.key) as f:
        d = int(f.read().strip(), 16)
    t0 = time.time()
    ch = call(a.url, token, a.device + "_get_challenge", {})
    if not ch.get("ok"):
        sys.exit("no challenge: %s" % ch.get("error"))
    nonce = bytes.fromhex(ch["challenge"])
    sig = p256.sign_command(d, nonce, p256.COMMANDS[a.command], a.slot)
    res = call(a.url, token, a.device + "_signed_command",
               {"challenge": ch["challenge"], "key_slot": a.slot, "command": a.command, "signature": sig.hex()})
    print("%s: %s (%.1f s)" % (a.command, res.get("result"), time.time() - t0))
    return 0 if res.get("result") == "ok" else 1


# ------------------------------------------- mock: Home Assistant and the Pico
class Door:
    """The Pico's rules: one live challenge, good for 30 s and for one attempt."""

    def __init__(self, keys):
        self.keys = keys  # {slot: 64 bytes X||Y}
        self.lock = threading.Lock()
        self.nonce = None
        self.issued = 0.0
        self.state = "Closed"
        self.moving_until = 0.0
        self.target = "Closed"

    def status(self):
        with self.lock:
            if self.state in ("Opening", "Closing") and time.time() >= self.moving_until:
                self.state = self.target
            return self.state

    def get_challenge(self):
        with self.lock:
            self.nonce = secrets.token_bytes(16)
            self.issued = time.time()
            return {"ok": True, "challenge": self.nonce.hex(), "lifetime_s": CHALLENGE_LIFETIME_S}

    def signed_command(self, data):
        try:
            nonce = bytes.fromhex(data["challenge"])
            sig = bytes.fromhex(data["signature"])
            slot = data["key_slot"]
            cmd = p256.COMMANDS[data["command"]]
            if len(nonce) != 16 or len(sig) != 64 or type(slot) is not int or not 0 <= slot <= 255:
                raise ValueError
        except (KeyError, ValueError, TypeError):
            return {"result": "invalid_request"}
        with self.lock:
            if self.nonce is None or time.time() - self.issued > CHALLENGE_LIFETIME_S or nonce != self.nonce:
                return {"result": "no_challenge"}
            self.nonce = None  # used up, whatever comes next
            if slot not in self.keys:
                return {"result": "unknown_key"}
        time.sleep(0.4)  # the Pico needs about this long for the check
        if not p256.verify(self.keys[slot], p256.signed_message(nonce, cmd, slot), sig):
            return {"result": "bad_signature"}
        with self.lock:
            self.state, self.target = ("Opening", "Open") if cmd == 1 else ("Closing", "Closed")
            self.moving_until = time.time() + 8
        return {"result": "ok"}


def make_handler(door, token, device):
    class Handler(BaseHTTPRequestHandler):
        def reply(self, code, body):
            raw = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def authorised(self):
            if token and self.headers.get("Authorization") != "Bearer " + token:
                self.reply(401, {"message": "Unauthorized"})
                return False
            return True

        def do_GET(self):
            if not self.authorised():
                return
            state = door.status()
            entities = {
                "sensor.%s_%s_status" % (device, device): state,
                "binary_sensor.%s_%s" % (device, device): "off" if state == "Closed" else "on",
            }
            name = self.path.split("?")[0].removeprefix("/api/states/")
            if self.path.startswith("/api/states/") and name in entities:
                self.reply(200, {"entity_id": name, "state": entities[name], "attributes": {}})
            else:
                self.reply(404, {"message": "Entity not found."})

        def do_POST(self):
            if not self.authorised():
                return
            path, _, query = self.path.partition("?")
            try:
                data = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
            except ValueError:
                return self.reply(400, {"message": "Data should be valid JSON."})
            actions = {"/api/services/esphome/%s_get_challenge" % device: lambda: door.get_challenge(),
                       "/api/services/esphome/%s_signed_command" % device: lambda: door.signed_command(data)}
            if path not in actions:
                return self.reply(400, {"message": "Service not found."})
            if "return_response" not in query:
                return self.reply(400, {"message": "Service call requires responses but caller did not ask for "
                                                   "responses. Add ?return_response to query parameters."})
            self.reply(200, {"changed_states": [], "service_response": actions[path]()})

        def log_message(self, fmt, *args):
            print("%s  %s" % (time.strftime("%H:%M:%S"), fmt % args))

    return Handler


def mock(a):
    keys = {}
    for item in a.slot or []:
        slot, _, key = item.partition("=")
        raw = base64.b64decode(key)
        if not slot.isdigit() or len(raw) != 91 or not raw.startswith(p256.SPKI_PREFIX + b"\x04"):
            sys.exit("--slot wants N=<base64 public key as the app shows it>")
        keys[int(slot)] = raw[-64:]
    if not keys:
        sys.exit("give at least one --slot N=<public key>")
    door = Door(keys)
    print("Mock Home Assistant on port %d, device '%s', keys in slots %s, token %s"
          % (a.port, a.device, sorted(keys), "required" if a.token else "not checked"))
    ThreadingHTTPServer(("0.0.0.0", a.port), make_handler(door, a.token, a.device)).serve_forever()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="what", required=True)
    sub.add_parser("keygen").add_argument("name")
    for name in ("open", "close"):
        c = sub.add_parser(name)
        c.add_argument("--key", required=True, help="private key file made by keygen")
        c.add_argument("--slot", type=int, required=True, help="slot number that tools/keys.py printed")
        c.add_argument("--url", required=True, help="Home Assistant, e.g. https://<id>.ui.nabu.casa")
        c.add_argument("--token", help="long-lived access token (or HA_TOKEN)")
        c.add_argument("--device", default="garagentor", help="ESPHome device name")
        c.set_defaults(command=name)
    m = sub.add_parser("mock")
    m.add_argument("--slot", action="append", metavar="N=KEY")
    m.add_argument("--port", type=int, default=8123)
    m.add_argument("--token", help="if given, calls need this bearer token")
    m.add_argument("--device", default="garagentor")
    a = ap.parse_args()
    if a.what == "keygen":
        keygen(a.name)
    elif a.what == "mock":
        mock(a)
    else:
        sys.exit(command(a))


if __name__ == "__main__":
    main()
