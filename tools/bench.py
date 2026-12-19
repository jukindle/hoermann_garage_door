#!/usr/bin/env python3
"""PC side of the bench bridge: runs test tiers 2, 3 and 4 against the bench build.

    ~/.platformio/penv/bin/python tools/bench.py                 # everything, 30 min soak
    ~/.platformio/penv/bin/python tools/bench.py --soak-min 1    # quick run
    ~/.platformio/penv/bin/python tools/bench.py --only 2.1,3.5  # selected tests
    ~/.platformio/penv/bin/python tools/bench.py --make-key      # once, then flash the bench build

The command tests sign with a bench key: --make-key writes bench.key (private,
stays on this PC) and include/bench_key.h (public, compiled into the bench
build only, slot 200). Without it those tests fail with "no bench key".

The bridge (core 1 of the Pico) plays the door drive and the ESP32 and streams
every edge on the four UART lines and the LED pin with a microsecond timestamp
taken on the board. This script decodes those edges into UART frames, so all
timing numbers are measured on the Pico, not through USB.
"""
import argparse
import bisect
import glob
import json
import os
import struct
import sys
import threading
import time

import p256

try:
    import serial
except ImportError:  # --make-key works without it
    serial = None

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BENCH_KEY_FILE = os.path.join(ROOT, "bench.key")
BENCH_KEY_HEADER = os.path.join(ROOT, "include", "bench_key.h")
BENCH_SLOT = 200
BENCH_KEY = None  # private key (int), loaded in main()

BIT = 1e6 / 19200.0
CHAR = 10 * BIT
# Idle time that ends a frame. The real drive pauses up to about 2 ms between
# the break and the data and between byte pairs.
FRAME_GAP = 2500
CH_DRIVE, CH_FW_BUS, CH_ESP, CH_FW_ESP, CH_LED, CH_PIN_RX, CH_PIN_TX, CH_PIN_ESP = range(8)
CH_NAMES = ["drive->fw", "fw->drive", "esp->fw", "fw->esp", "led", "GP1 bus in", "GP0 bus out", "GP4 to ESP"]

CMD_INFO, CMD_SEND, CMD_JUMPER, CMD_STREAM, CMD_NOISE, CMD_STALL, CMD_CAPTURE = range(1, 8)


# ----------------------------------------------------------------- protocol
def crc8(data):
    crc = 0xF3
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = ((crc << 1) ^ 0x07) & 0xFF if crc & 0x80 else (crc << 1) & 0xFF
    return crc


def with_crc(data):
    return bytes(data) + bytes([crc8(data)])


def broadcast(counter, status):
    return with_crc([0x00, ((counter & 15) << 4) | 2, status & 0xFF, status >> 8])


def status_request(counter):
    return with_crc([0x28, ((counter & 15) << 4) | 1, 0x20])


def bus_scan(counter):
    return with_crc([0x28, ((counter & 15) << 4) | 2, 0x01, 0x80])


def status_reply(counter, word=0x1000):
    return with_crc([0x80, (((counter + 1) & 15) << 4) | 3, 0x29, word & 0xFF, word >> 8])


def scan_reply(counter):
    return with_crc([0x80, (((counter + 1) & 15) << 4) | 2, 0x14, 0x28])


def esp_command(action):
    return bytes([0x55, 0x01, 0x01, action, (0x55 + 0x01 + 0x01 + action) & 0xFF])


def esp_status(status):
    f = [0x55, 0x00, 0x02, status & 0xFF, status >> 8]
    return bytes(f + [sum(f) & 0xFF])


def esp_frame(cmd, data=b""):
    f = bytes([0x55, cmd, len(data)]) + bytes(data)
    return f + bytes([sum(f) & 0xFF])


def split_esp(data):
    """Cuts a run of bytes on the ESP link into (cmd, data) frames. The firmware
    sends frames back to back, so one captured burst can hold several."""
    out = []
    d = bytes(data)
    i = 0
    while i + 4 <= len(d):
        if d[i] != 0x55:
            i += 1
            continue
        n = d[i + 2]
        if i + 4 + n <= len(d) and sum(d[i:i + 3 + n]) & 0xFF == d[i + 3 + n]:
            out.append((d[i + 1], d[i + 3:i + 3 + n]))
            i += 4 + n
        else:
            i += 1
    return out


AUTH_CODES = ["ok", "bad_signature", "no_challenge", "unknown_key", "bad_command", "bus_down", "busy", "not_ready"]
WORD_OF = {1: 0x1001, 2: 0x1002}


def make_bench_key():
    d = p256.new_private_key()
    with open(BENCH_KEY_FILE, "w") as f:
        f.write("%064x\n" % d)
    os.chmod(BENCH_KEY_FILE, 0o600)
    pub = p256.public_point(d)
    rows = ",\n    ".join(", ".join("0x%02x" % b for b in pub[i:i + 16]) for i in range(0, 64, 16))
    with open(BENCH_KEY_HEADER, "w") as f:
        f.write("// Written by tools/bench.py --make-key. Bench build only (slot 200). Do not edit.\n"
                "#pragma once\n#include <stdint.h>\n\nstatic const uint8_t BENCH_KEY[64] = {\n    %s};\n" % rows)
    print("Wrote bench.key and include/bench_key.h. Now flash the bench build: tools/flash.sh bench")


def load_bench_key():
    try:
        with open(BENCH_KEY_FILE) as f:
            return int(f.read().strip(), 16)
    except (OSError, ValueError):
        return None


def hx(b):
    return " ".join("%02X" % x for x in b)


# ------------------------------------------------------------- UART decoding
class Frame:
    __slots__ = ("t_break", "break_us", "t_first", "t_last", "data")

    def __init__(self):
        self.t_break = None   # falling edge of the sync break
        self.break_us = None  # low time of the break
        self.t_first = None   # start bit of the first byte
        self.t_last = None    # start bit of the last byte
        self.data = bytearray()

    @property
    def t_start(self):
        return self.t_break if self.t_break is not None else self.t_first

    @property
    def t_end(self):  # end of the last stop bit
        return (self.t_last + CHAR) if self.t_last is not None else self.t_break + self.break_us

    @property
    def mark_us(self):
        if self.t_break is None or self.t_first is None:
            return None
        return self.t_first - (self.t_break + self.break_us)

    def __repr__(self):
        brk = "" if self.t_break is None else "brk %.0f us + " % self.break_us
        return "<%.3f ms %s%s>" % (self.t_start / 1000.0, brk, hx(self.data))


class UartDecoder:
    """Turns the edge list of one line into frames (optional break + bytes)."""

    def __init__(self):
        self.ts = []
        self.lv = []
        self.pos = 0        # next edge index to look at
        self.t_free = 0     # earliest time a new start bit may begin
        self.cur = None
        self.frames = []
        self.initial = 1

    def add_edge(self, t, level):
        self.ts.append(t)
        self.lv.append(level)

    def level_at(self, t):
        i = bisect.bisect_right(self.ts, t) - 1
        return self.lv[i] if i >= 0 else self.initial

    def _close(self):
        if self.cur is not None:
            self.frames.append(self.cur)
            self.cur = None

    def _byte(self, t0, value):
        c = self.cur
        if c is not None:
            ref = c.t_last if c.t_last is not None else c.t_break + c.break_us - CHAR
            if t0 - ref > CHAR + FRAME_GAP:
                self._close()
                c = None
        if c is None:
            c = self.cur = Frame()
        if c.t_first is None:
            c.t_first = t0
        c.t_last = t0
        c.data.append(value)

    def _break(self, t0, dur):
        self._close()
        self.cur = Frame()
        self.cur.t_break = t0
        self.cur.break_us = dur

    def process(self, horizon):
        ts, lv = self.ts, self.lv
        while self.pos < len(ts):
            t0 = ts[self.pos]
            if lv[self.pos] != 0 or t0 < self.t_free:
                self.pos += 1
                continue
            if horizon < t0 + 10.5 * BIT:
                break
            value = 0
            for i in range(8):
                if self.level_at(t0 + (1.5 + i) * BIT):
                    value |= 1 << i
            if self.level_at(t0 + 9.5 * BIT):
                self._byte(t0, value)
                self.t_free = t0 + 9.5 * BIT
            else:
                # stop bit low: a break. It ends with the next rising edge.
                j = self.pos + 1
                while j < len(ts) and not (lv[j] == 1 and ts[j] > t0 + 9.5 * BIT):
                    j += 1
                if j >= len(ts):
                    break  # still low
                self._break(t0, ts[j] - t0)
                self.t_free = ts[j]
            self.pos += 1
        if self.cur is not None and horizon > self.cur.t_end + CHAR + FRAME_GAP + 500:
            self._close()
        if self.pos > 20000:  # keep memory flat in long runs
            keep = self.pos - 4
            self.initial = lv[keep - 1]
            del ts[:keep]
            del lv[:keep]
            self.pos -= keep


# -------------------------------------------------------------------- bridge
def find_port():
    ports = sorted(glob.glob("/dev/serial/by-id/usb-Raspberry_Pi_Pico*"))
    return ports[0] if ports else None


class BridgeError(Exception):
    pass


class Bridge:
    def __init__(self, port=None):
        self.port_name = port
        self.lock = threading.Condition()
        self.ser = None
        self._open()

    # --- connection
    def _open(self, timeout=15.0):
        end = time.time() + timeout
        while True:
            port = self.port_name or find_port()
            try:
                if port is None:
                    raise serial.SerialException("no Pico serial port")
                self.ser = serial.Serial(port, 115200, timeout=0.05)
                break
            except (serial.SerialException, OSError):
                if time.time() > end:
                    raise BridgeError("cannot open the Pico's serial port")
                time.sleep(0.05)
        self.t_opened = time.time()
        self.dec = [UartDecoder() for _ in range(8)]
        self.led_edges = []
        self.horizon = 0
        self.ref = None
        self.info_rx = None
        self.alive = True
        self.reader = threading.Thread(target=self._read_loop, daemon=True)
        self.reader.start()
        self._cmd(CMD_STREAM, b"\x00")
        time.sleep(0.2)
        with self.lock:
            self.info_rx = None
        inf = self.info()
        self.base_dropped = inf["dropped"]
        self.base_qerr = inf["queue_errors"]
        self.boot_info = inf
        with self.lock:
            self.ref = inf["now"]
            self.led_initial = (inf["levels"] >> CH_LED) & 1
            self.dec = [UartDecoder() for _ in range(8)]
            self.led_edges = []
        self._cmd(CMD_CAPTURE, b"\x1f")
        self._cmd(CMD_STREAM, b"\x01")
        t0 = time.time()
        while self.horizon == 0:
            if time.time() - t0 > 3:
                raise BridgeError("bridge does not stream")
            time.sleep(0.01)

    def close(self):
        try:
            self._cmd(CMD_STREAM, b"\x00")
            time.sleep(0.05)
        except Exception:
            pass
        self.alive = False
        try:
            self.ser.close()
        except Exception:
            pass

    def reopen(self, timeout=15.0):
        self.alive = False
        try:
            self.ser.close()
        except Exception:
            pass
        self._open(timeout)

    # --- receive
    def _read_loop(self):
        buf = bytearray()
        ser = self.ser
        while self.alive:
            try:
                chunk = ser.read(4096)
            except Exception:
                with self.lock:
                    self.alive = False
                    self.t_lost = time.time()
                    self.lock.notify_all()
                return
            if not chunk:
                continue
            buf += chunk
            i = 0
            n = len(buf)
            with self.lock:
                while True:
                    if n - i < 3:
                        break
                    if buf[i] != 0x5A:
                        i += 1
                        continue
                    ln = buf[i + 2]
                    if n - i < 3 + ln:
                        break
                    self._record(buf[i + 1], bytes(buf[i + 3:i + 3 + ln]))
                    i += 3 + ln
                self.lock.notify_all()
            del buf[:i]

    def _unwrap(self, t32):
        d = (t32 - (self.ref & 0xFFFFFFFF)) & 0xFFFFFFFF
        if d >= 0x80000000:
            d -= 0x100000000
        t = self.ref + d
        if t > self.ref:
            self.ref = t
        return t

    def _record(self, typ, p):
        if typ == ord("E"):
            if self.ref is None:
                return
            for k in range(0, len(p), 5):
                t32, flags = struct.unpack_from("<IB", p, k)
                t = self._unwrap(t32)
                ch = flags & 7
                level = flags >> 7
                if ch == CH_LED:
                    self.led_edges.append((t, level))
                else:
                    self.dec[ch].add_edge(t, level)
        elif typ == ord("T"):
            if self.ref is None:
                return
            (t,) = struct.unpack("<Q", p)
            self.ref = max(self.ref, t)
            self.horizon = t
            for d in self.dec:
                d.process(t)
        elif typ == ord("G"):
            (self.gpio_rx,) = struct.unpack("<I", p)
        elif typ == ord("I"):
            ver, now, dropped, loop_max, qerr, wd, levels, cmd_en = struct.unpack("<BQIIIBBB", p)
            self.info_rx = dict(version=ver, now=now, dropped=dropped, loop_max_us=loop_max,
                                queue_errors=qerr, watchdog_reboot=wd, levels=levels,
                                cmd_en_pin=cmd_en)

    # --- commands
    def _cmd(self, cmd, payload=b""):
        body = bytes([cmd, len(payload)]) + payload
        self.ser.write(b"\xA5" + body + bytes([sum(body) & 0xFF]))

    def info(self, reset_loop_max=False):
        with self.lock:
            self.info_rx = None
        self._cmd(CMD_INFO, bytes([1 if reset_loop_max else 0]))
        with self.lock:
            if not self.lock.wait_for(lambda: self.info_rx is not None, timeout=2.0):
                raise BridgeError("no answer from the bridge")
            return self.info_rx

    def send(self, ch, data, at=0, brk=833):
        self._cmd(CMD_SEND, struct.pack("<BHQ", 0 if ch == CH_DRIVE else 1, brk, int(at)) + bytes(data))

    def jumper(self, closed):
        self._cmd(CMD_JUMPER, bytes([1 if closed else 0]))

    def noise(self, ch, ms, seed):
        self._cmd(CMD_NOISE, struct.pack("<BII", 0 if ch == CH_DRIVE else 1, ms, seed))

    def capture(self, mask):
        self._cmd(CMD_CAPTURE, bytes([mask]))

    def gpio(self):
        """Raw level of GP0..GP29 as a bit mask."""
        with self.lock:
            self.gpio_rx = None
        self._cmd(8)
        with self.lock:
            if not self.lock.wait_for(lambda: self.gpio_rx is not None, timeout=2.0):
                raise BridgeError("no answer from the bridge")
            return self.gpio_rx

    def wiring_check(self):
        """Checks the five bench wires one by one. Returns a list of problems."""
        bad = []

        def bit(pin):
            return (self.gpio() >> pin) & 1

        # GP12 -> GP6: jumper line follows
        self.jumper(True)
        time.sleep(0.05)
        low = bit(6)
        self.jumper(False)
        time.sleep(0.05)
        if low != 0 or bit(6) != 1:
            bad.append("GP12 (pin 16) -> GP6 (pin 9)")
        # The other four are judged by what the firmware does with a poll cycle.
        self.jumper(True)
        time.sleep(0.2)
        self.flush()
        t = self.now() + 300000
        for k in range(4):
            self.send(CH_DRIVE, broadcast(k, 0x0002), t + k * 50000)
            self.send(CH_DRIVE, status_request(k), t + k * 50000 + 8000)
        self.send(CH_ESP, esp_command(4), t + 70000, 0)
        self.wait_until(t + 350000)
        led_on = (self.gpio() >> 15) & 1
        replies = self.take(CH_FW_BUS)
        status = self.take(CH_FW_ESP)
        self.jumper(False)
        if not led_on and not replies:
            bad.append("GP8 (pin 11) -> GP1 (pin 2)")
            bad.append("GP9, GP10, GP11 wires: not testable without GP8 -> GP1")
        else:
            if not replies:
                bad.append("GP9 (pin 12) -> GP0 (pin 1)")
            elif not any(len(f.data) == 6 and f.data[3] == 0x08 for f in replies):
                bad.append("GP10 (pin 14) -> GP5 (pin 7)" + ("" if not any("GP12" in x for x in bad) else " (not testable: jumper wire missing)"))
            if not status:
                bad.append("GP11 (pin 15) -> GP4 (pin 6)")
        time.sleep(0.3)
        self.flush()
        return bad

    def stall(self):
        self._cmd(CMD_STALL)

    # --- time and data
    def now(self):
        return self.horizon

    def wait_until(self, t_pico):
        with self.lock:
            ok = self.lock.wait_for(lambda: self.horizon >= t_pico or not self.alive,
                                    timeout=(t_pico - self.horizon) / 1e6 + 5.0)
            if not self.alive:
                raise BridgeError("serial connection lost")
            if not ok:
                raise BridgeError("bridge time does not advance")

    def sleep(self, seconds):
        self.wait_until(self.now() + seconds * 1e6)

    def take(self, ch):
        with self.lock:
            f = self.dec[ch].frames
            self.dec[ch].frames = []
            return f

    def take_led(self):
        with self.lock:
            e = self.led_edges
            self.led_edges = []
            return e

    def flush(self):
        for ch in range(4):
            self.take(ch)
        self.take_led()

    def check_health(self):
        inf = self.info()
        problems = []
        if inf["dropped"] != self.base_dropped:
            problems.append("bridge dropped %d edges" % (inf["dropped"] - self.base_dropped))
            self.base_dropped = inf["dropped"]
        if inf["queue_errors"] != self.base_qerr:
            problems.append("bridge queue errors: %d" % (inf["queue_errors"] - self.base_qerr))
            self.base_qerr = inf["queue_errors"]
        return problems


# ------------------------------------------------------------ test machinery
class Run:
    """Result of one scripted exchange: frames per channel and the LED edges."""

    def __init__(self):
        self.frames = [[], [], [], []]
        self.led = []
        self.t0 = 0
        self.slip_us = 0
        self.problems = []


def execute(br, sends, settle=0.15, lead=0.06):
    """sends: list of (offset_us, channel, bytes, break_us), any order.
    Schedules them on the Pico's clock and returns everything captured."""
    br.sleep(0.02)
    br.flush()
    run = Run()
    sends = sorted(sends, key=lambda s: s[0])
    t0 = run.t0 = br.now() + lead * 1e6
    i = 0
    total = sends[-1][0] if sends else 0
    while i < len(sends):
        now = br.now()
        # at most ~48 queued, at most 0.5 s ahead
        j = i
        while j < len(sends) and j - i < 12 and t0 + sends[j][0] < now + 500000:
            j += 1
        inflight = sum(1 for s in sends[max(0, i - 60):i] if t0 + s[0] > now - 5000)
        if j > i and inflight + (j - i) <= 52:
            for s in sends[i:j]:
                if t0 + s[0] < now + 3000:
                    run.slip_us = max(run.slip_us, now + 3000 - (t0 + s[0]))
                br.send(s[1], s[2], t0 + s[0], s[3])
            i = j
        else:
            br.sleep(0.004)
        if not br.alive:
            raise BridgeError("serial connection lost")
    br.wait_until(t0 + total + settle * 1e6 + 6000)
    for ch in range(4):
        run.frames[ch] = br.take(ch)
    run.led = br.take_led()
    run.problems = br.check_health()
    if run.slip_us > 0:
        run.problems.append("PC fell behind the schedule by %.1f ms" % (run.slip_us / 1000.0))
    return run


def cycles(n, period_ms, status=0x0002, request=True, brk=833, start_us=0, counter0=0, gap_us=8000,
           status_fn=None):
    """n poll cycles: broadcast, then (optionally) a status request."""
    out = []
    for k in range(n):
        t = start_us + k * period_ms * 1000
        c = (counter0 + k) & 15
        st = status_fn(k) if status_fn else status
        out.append((t, CH_DRIVE, broadcast(c, st), brk))
        if request:
            out.append((t + gap_us, CH_DRIVE, status_request(c), brk))
    return out


def is_request(data):
    d = bytes(data)
    if len(d) == 4 and d[0] == 0x28 and (d[1] & 15) == 1 and d[2] == 0x20 and crc8(d) == 0:
        return "status"
    if len(d) == 5 and d[0] == 0x28 and (d[1] & 15) == 2 and d[2] == 1 and d[3] == 0x80 and crc8(d) == 0:
        return "scan"
    return None


def pair(run):
    """Matches every frame the firmware sent on the bus to the drive frame before it.
    Returns (pairs, strays): pairs = [(drive_frame, [fw frames until the next drive frame])]."""
    drive = run.frames[CH_DRIVE]
    fw = run.frames[CH_FW_BUS]
    pairs = []
    strays = []
    k = 0
    for i, d in enumerate(drive):
        t_next = drive[i + 1].t_start if i + 1 < len(drive) else float("inf")
        while k < len(fw) and fw[k].t_start < d.t_end:
            strays.append(fw[k])
            k += 1
        mine = []
        while k < len(fw) and fw[k].t_start < t_next:
            mine.append(fw[k])
            k += 1
        pairs.append((d, mine))
    strays.extend(fw[k:])
    return pairs, strays


class Stats:
    def __init__(self):
        self.n = 0
        self.lo = float("inf")
        self.hi = float("-inf")
        self.total = 0.0

    def add(self, v):
        self.n += 1
        self.total += v
        self.lo = min(self.lo, v)
        self.hi = max(self.hi, v)

    @property
    def mean(self):
        return self.total / self.n if self.n else float("nan")

    def __str__(self):
        if not self.n:
            return "no samples"
        return "min %.0f / mean %.0f / max %.0f us (n=%d)" % (self.lo, self.mean, self.hi, self.n)


class Timing:
    def __init__(self):
        self.delay = Stats()   # end of request -> start of our break
        self.brk = Stats()     # break low time
        self.mark = Stats()    # break end -> first start bit
        self.bit = Stats()     # bit time inside the reply

    def add(self, req, rep):
        self.delay.add(rep.t_start - req.t_end)
        if rep.break_us is not None:
            self.brk.add(rep.break_us)
            if rep.mark_us is not None:
                self.mark.add(rep.mark_us)
        if len(rep.data) > 1:
            self.bit.add((rep.t_last - rep.t_first) / (10.0 * (len(rep.data) - 1)))


TIMING = Timing()


def check_replies(run, expect, timing=True):
    """expect(drive_bytes, index_of_request) -> expected reply bytes or None.
    Returns (number of correct replies, list of error strings)."""
    pairs, strays = pair(run)
    errors = ["stray frame from the firmware: %r" % f for f in strays]
    good = 0
    req_index = 0
    for d, replies in pairs:
        kind = is_request(d.data)
        want = expect(bytes(d.data), req_index) if kind else None
        if kind:
            req_index += 1
        if want is None:
            if replies:
                errors.append("unexpected reply to %s: %r" % (hx(d.data), replies))
            continue
        if len(replies) != 1:
            errors.append("request %s at %.1f ms: %d replies" % (hx(d.data), (d.t_start - run.t0) / 1000, len(replies)))
            continue
        r = replies[0]
        if bytes(r.data) != want:
            errors.append("request %s: got %s, want %s" % (hx(d.data), hx(r.data), hx(want)))
            continue
        if r.t_break is None:
            errors.append("reply without a sync break: %r" % r)
            continue
        good += 1
        if timing:
            TIMING.add(d, r)
    errors.extend(run.problems)
    return good, errors


def default_reply(d, _i):
    k = is_request(d)
    c = d[1] >> 4
    return status_reply(c) if k == "status" else scan_reply(c)


def reply_words(run):
    """Response word of every status reply, in order (None if malformed)."""
    words = []
    pairs, _ = pair(run)
    for d, replies in pairs:
        if is_request(d.data) != "status":
            continue
        if len(replies) == 1 and len(replies[0].data) == 6 and crc8(replies[0].data) == 0 \
                and bytes(replies[0].data[:3]) == status_reply(d.data[1] >> 4)[:3]:
            words.append(replies[0].data[3] | (replies[0].data[4] << 8))
        else:
            words.append(None)
    return words


RESULTS = []


def report(test_id, name, ok, detail):
    RESULTS.append(dict(id=test_id, name=name, ok=bool(ok), detail=detail))
    print("%-5s %-4s %s\n      %s" % (test_id, "PASS" if ok else "FAIL", name, detail), flush=True)


def summarize(errors, limit=3):
    if not errors:
        return ""
    return "; ".join(errors[:limit]) + (" (+%d more)" % (len(errors) - limit) if len(errors) > limit else "")


# ------------------------------------------------------------------- tier 2
def t2_1(br, a):
    sends = [(k * 30000, CH_DRIVE, bus_scan(k), 833) for k in range(16)]
    run = execute(br, sends)
    good, err = check_replies(run, default_reply)
    report("2.1", "Bus scan, counters 0..F", good == 16 and not err,
           "%d/16 exact replies. %s" % (good, summarize(err)))


def t2_2(br, a):
    for period in a.periods:
        run = execute(br, cycles(1000, period))
        good, err = check_replies(run, default_reply)
        report("2.2", "1000 cycles broadcast + status request, %d ms period" % period,
               good == 1000 and not err, "%d/1000 exact replies. %s" % (good, summarize(err)))


def t2_3(br, a):
    bad = [
        ("corrupt CRC", bytes([0x28, 0xA1, 0x20, 0x2F])),
        ("corrupt CRC scan", bytes([0x28, 0x32, 0x01, 0x80, 0xED])),
        ("other address", with_crc([0x29, 0xA1, 0x20])),
        ("other address scan", with_crc([0x29, 0x32, 0x01, 0x80])),
        ("truncated request", bytes([0x28, 0xA1, 0x20])),
        ("truncated scan", bytes([0x28, 0x32, 0x01, 0x80])),
        ("unknown command", with_crc([0x28, 0xA1, 0x21])),
        ("echo of a reply", status_reply(3)),
    ]
    sends = [(k * 150000, CH_DRIVE, f, 833) for k, (_, f) in enumerate(bad)]
    sends.append((len(bad) * 150000, CH_DRIVE, status_request(5), 833))
    run = execute(br, sends)
    good, err = check_replies(run, lambda d, i: status_reply(5) if d == status_request(5) else None)
    report("2.3", "Corrupt CRC, other address, truncated frame", good == 1 and not err,
           "%d bad frames, 150 ms apart; replies to them: %d; valid request afterwards answered: %s. %s"
           % (len(bad), sum(1 for e in err if e.startswith('unexpected') or e.startswith('stray')), good == 1, summarize(err)))


def t2_4(br, a):
    br.capture(0x1E)  # do not record our own noise
    br.noise(CH_DRIVE, 10000, 0xC0FFEE)
    br.sleep(0.05)
    br.flush()
    br.sleep(10.1)
    during = br.take(CH_FW_BUS)
    br.capture(0x1F)
    run = execute(br, cycles(20, 50))
    good, err = check_replies(run, default_reply)
    report("2.4", "10 s of random bytes, then normal cycles", good == 20 and not err,
           "%d frames from the firmware during the noise (a reply needs a CRC-valid request); "
           "afterwards %d/20 replies, starting with the first valid request. %s"
           % (len(during), good, summarize(err)))


def t2_5(br, a):
    run1 = execute(br, cycles(50, 50, brk=833))
    g1, e1 = check_replies(run1, default_reply)
    run2 = execute(br, cycles(50, 50, brk=0))
    g2, e2 = check_replies(run2, default_reply)
    report("2.5", "Requests with and without a preceding break", g1 == 50 and g2 == 50 and not e1 and not e2,
           "with break %d/50, without break %d/50 exact replies. %s" % (g1, g2, summarize(e1 + e2)))


def t2_6(br, a):
    minutes = a.soak_min
    n_total = int(minutes * 60 * 1000 / 50)
    good = 0
    errs = []
    done = 0
    t_start = time.time()
    while done < n_total:
        n = min(2400, n_total - done)  # 2 minutes per chunk
        run = execute(br, cycles(n, 50, counter0=done))
        g, e = check_replies(run, default_reply)
        good += g
        errs += e
        done += n
        print("      soak: %d/%d cycles, %d good, %d errors, %.0f s"
              % (done, n_total, good, len(errs), time.time() - t_start), flush=True)
    report("2.6", "Soak: %g min at a 50 ms poll period" % minutes, good == n_total and not errs,
           "%d/%d exact replies, %d errors. %s" % (good, n_total, len(errs), summarize(errs)))


def t2_7(br, a):
    br.sleep(3.3)  # let the LED go off first
    br.flush()
    led0 = (br.info()["levels"] >> CH_LED) & 1
    run = execute(br, cycles(40, 50), settle=3.6)
    bc = [f for f in run.frames[CH_DRIVE] if len(f.data) == 5 and f.data[0] == 0]
    ok = led0 == 0 and len(run.led) == 2 and run.led[0][1] == 1 and run.led[1][1] == 0 and bc
    detail = "LED edges: %r" % run.led
    if ok:
        on_delay = run.led[0][0] - bc[0].t_end
        off_delay = run.led[1][0] - bc[-1].t_end
        ok = 0 <= on_delay < 5000 and abs(off_delay - 3e6) < 50000
        detail = ("GP15 low before; high %.2f ms after the first broadcast; low %.3f s after the last one"
                  % (on_delay / 1000, off_delay / 1e6))
    report("2.7", "LED output GP15 (read back by the bridge)", ok, detail)


# ------------------------------------------------------------------- tier 3
def status_frames(run):
    return run.frames[CH_FW_ESP]


def t3_1(br, a):
    seq = [0x0002, 0x0040, 0x0001, 0x0060, 0x0002, 0x0212, 0x0102, 0x000A, 0x0080, 0x0010, 0x0002]
    run = execute(br, cycles(len(seq) * 4, 50, status_fn=lambda k: seq[k // 4]))
    bcs = [f for f in run.frames[CH_DRIVE] if len(f.data) == 5 and f.data[0] == 0]
    sf = status_frames(run)
    errs = list(run.problems)
    lat = Stats()
    prev = None
    for b in bcs:
        st = b.data[2] | (b.data[3] << 8)
        if st == prev:
            continue
        prev = st
        hit = [f for f in sf if b.t_end <= f.t_start < b.t_end + 100000]
        if not hit or bytes(hit[0].data) != esp_status(st):
            errs.append("status %04X: no matching frame within 100 ms (%r)" % (st, hit))
        else:
            lat.add(hit[0].t_start - b.t_end)
    bad = [f for f in sf if len(f.data) != 6 or sum(f.data[:5]) & 0xFF != f.data[5]]
    if bad:
        errs.append("malformed status frames: %r" % bad[:3])
    report("3.1", "Broadcast status changes", not errs and lat.n == len(seq),
           "%d changes, each followed by the matching frame; latency %s. %s" % (lat.n, lat, summarize(errs)))


def t3_2(br, a):
    run = execute(br, cycles(240, 50, status=0x0002))  # 12 s
    sf = status_frames(run)
    gaps = [(sf[i + 1].t_start - sf[i].t_start) / 1000.0 for i in range(len(sf) - 1)]
    # the first frame can come early (status change at the start); look at the steady part
    steady = gaps[1:] if len(gaps) > 2 else gaps
    ok = len(steady) >= 9 and all(abs(g - 1000) <= 100 for g in steady) \
        and all(bytes(f.data) == esp_status(0x0002) for f in sf) and not run.problems
    report("3.2", "Status unchanged: one frame every 1000 ms", ok,
           "%d frames in 12 s; intervals %.1f .. %.1f ms. %s"
           % (len(sf), min(steady) if steady else 0, max(steady) if steady else 0, summarize(run.problems)))


def t3_3(br, a):
    sends = cycles(40, 50, status=0x0001) + cycles(40, 50, status=0x0001, start_us=7000000)
    run = execute(br, sends)
    bcs = [f for f in run.frames[CH_DRIVE] if len(f.data) == 5 and f.data[0] == 0]
    last_before = [b for b in bcs if b.t_start < run.t0 + 5e6][-1]
    first_after = [b for b in bcs if b.t_start > run.t0 + 5e6][0]
    sf = status_frames(run)
    in_gap = [f for f in sf if last_before.t_end < f.t_start < first_after.t_end]
    late = [f for f in in_gap if f.t_start > last_before.t_end + 3.0e6 + 20000]
    resumed = [f for f in sf if f.t_start >= first_after.t_end]
    ok = not late and resumed and resumed[0].t_start - first_after.t_end < 100000 \
        and len(in_gap) in (2, 3, 4) and not run.problems
    report("3.3", "Broadcasts stop for 5 s, then resume", ok,
           "silence of %.2f s: %d frames in the first 3 s, last one %.2f s after the last broadcast, none later; "
           "first frame %.2f ms after the first new broadcast. %s"
           % ((first_after.t_start - last_before.t_end) / 1e6, len(in_gap),
              (in_gap[-1].t_start - last_before.t_end) / 1e6 if in_gap else 0,
              (resumed[0].t_start - first_after.t_end) / 1000 if resumed else -1, summarize(run.problems)))


def command_cycles(actions, status):
    """One upstream-style unsigned command per 3 cycles, 12 ms before a status request."""
    sends = cycles(3 * len(actions) + 2, 50, status=status)
    for k, act in enumerate(actions):
        t = (2 + 3 * k) * 50000
        sends.append((t - 12000, CH_ESP, esp_command(act), 0))
    return sends


VERIFY_TIMING = Timing()   # replies sent while core 1 was checking a signature
VERIFY_MS = Stats()        # signed frame complete -> result frame
VERIFY_ERRORS = []


class Exchange:
    """One signed command, played as phone and ESP32, while the simulated drive
    keeps polling every 50 ms. Everything is scheduled on the Pico's clock."""

    def __init__(self, br, status=0x0002):
        self.br = br
        self.status = status
        self.run = Run()
        self.fw_esp = []          # (t_end, cmd, data) of every frame the firmware sent to the ESP
        self.requests = True      # status requests on/off (broadcasts always go on while polling)
        self.polling = True
        self.k = 0
        br.sleep(0.02)
        br.flush()
        self.run.t0 = self.t_next = br.now() + 60000

    def pump(self, until):
        """Lets time pass until 'until' (Pico clock): tops up the drive's polls, collects frames."""
        br = self.br
        while True:
            now = br.now()
            while self.polling and self.t_next < now + 300000:
                c = self.k & 15
                br.send(CH_DRIVE, broadcast(c, self.status), self.t_next, 833)
                if self.requests:
                    br.send(CH_DRIVE, status_request(c), self.t_next + 8000, 833)
                self.k += 1
                self.t_next += 50000
            if not self.polling:
                self.t_next = max(self.t_next, now + 60000)
            self.collect()
            if now >= until:
                return
            br.wait_until(min(until, now + 100000))

    def collect(self):
        for ch in range(4):
            got = self.br.take(ch)
            self.run.frames[ch].extend(got)
            if ch == CH_FW_ESP:
                for f in got:
                    self.fw_esp.extend((f.t_end, cmd, data) for cmd, data in split_esp(f.data))

    def send_esp(self, frame, at):
        """8 bytes at a time, back to back. Returns when the last byte has left."""
        step = 8 * CHAR + 200
        for n, i in enumerate(range(0, len(frame), 8)):
            self.br.send(CH_ESP, frame[i:i + 8], at + n * step, 0)
        return at + (len(frame) // 8) * step + (len(frame) % 8) * CHAR

    def wait_frame(self, cmd, after, timeout_s):
        deadline = self.br.now() + timeout_s * 1e6
        while True:
            hit = [f for f in self.fw_esp if f[1] == cmd and f[0] > after]
            if hit:
                return hit[0]
            if self.br.now() >= deadline:
                return None
            self.pump(min(deadline, self.br.now() + 20000))

    def challenge(self):
        """Returns (code, nonce); code None = no answer."""
        t = self.br.now() + 30000
        self.send_esp(esp_frame(0x10), t)
        f = self.wait_frame(0x10, t, 0.6)
        if f is None or len(f[2]) != 18:
            return None, None
        return f[2][0], bytes(f[2][1:17])

    def signed(self, nonce, command, slot=BENCH_SLOT, sig=None, sign_as=None):
        """Sends a signed command. Returns the result code (None = no answer)."""
        if sig is None:
            sig = p256.sign_command(BENCH_KEY, nonce, command if sign_as is None else sign_as, slot)
        frame = esp_frame(0x11, bytes(nonce) + bytes([slot, command]) + bytes(sig))
        t_sent = self.send_esp(frame, self.br.now() + 30000)
        f = self.wait_frame(0x11, t_sent - 5000, 4.5)
        if f is None or len(f[2]) != 5:
            return None
        self.t_sent, self.t_result = t_sent, f[0]
        if f[2][0] in (0, 1):  # a signature was really checked
            VERIFY_MS.add((f[0] - t_sent) / 1000.0)
            self.verify_window = (t_sent, f[0])
        return f[2][0]

    def finish(self, extra_s=0.4):
        """Runs on for a moment, then returns the response word of every status reply."""
        self.pump(self.br.now() + extra_s * 1e6)
        self.polling = False
        self.br.wait_until(self.t_next + 20000)
        self.collect()
        self.run.problems = self.br.check_health()
        # replies sent during the signature check, for test 4.4
        win = getattr(self, "verify_window", None)
        if win:
            pairs, _ = pair(self.run)
            for d, replies in pairs:
                if not (win[0] < d.t_end < win[1]) or not is_request(d.data):
                    continue
                want = default_reply(bytes(d.data), 0)
                if len(replies) == 1 and bytes(replies[0].data) == want:
                    VERIFY_TIMING.add(d, replies[0])
                else:
                    VERIFY_ERRORS.append("request %s during a signature check: %r" % (hx(d.data), replies))
        return reply_words(self.run)


def code_name(code):
    return "no answer" if code is None else AUTH_CODES[code] if code < len(AUTH_CODES) else "code %d" % code


def need_key(test_id, name):
    if BENCH_KEY is None:
        report(test_id, name, False, "no bench key: run tools/bench.py --make-key and flash the bench build")
        return False
    return True


def t3_4(br, a):
    br.jumper(False)
    br.sleep(0.2)
    acts = list(range(8)) + [8, 0xFF]
    run = execute(br, command_cycles(acts, 0x0040))
    words = reply_words(run)
    ex = Exchange(br, 0x0040)
    code, _ = ex.challenge()
    w2 = ex.finish()
    auth = [f for f in ex.fw_esp if f[1] != 0x00]
    ok = len(words) == 3 * len(acts) + 2 and all(w == 0x1000 for w in words + w2) and code is None and not auth \
        and not run.problems
    report("3.4", "Jumper open: the link is deaf", ok,
           "%d unsigned commands and a challenge request sent: %d replies to the drive, all 00 10: %s; "
           "challenge request answered: %s. %s"
           % (len(acts), len(words) + len(w2), all(w == 0x1000 for w in words + w2), code is not None,
              summarize(run.problems)))


def t3_5(br, a):
    name = "Jumper closed: signed open and close"
    if not need_key("3.5", name):
        return
    br.jumper(True)
    br.sleep(0.2)
    errs = []
    for cmd in (1, 2):
        ex = Exchange(br)
        ccode, nonce = ex.challenge()
        code = ex.signed(nonce, cmd) if ccode == 0 else None
        words = ex.finish()
        got = [w for w in words if w != 0x1000]
        if ccode != 0 or code != 0 or got != [WORD_OF[cmd]]:
            errs.append("command %d: challenge %s, result %s, words %s"
                        % (cmd, code_name(ccode), code_name(code), ["%04X" % w if w else "?" for w in got]))
        errs.extend(ex.run.problems)
    report("3.5", name, not errs,
           "each: challenge, signature by the bench key, result 'ok', its word in exactly one reply to the drive; "
           "signature check took %s ms. %s" % (VERIFY_MS, summarize(errs)))


def t3_5b(br, a):
    br.jumper(True)
    br.sleep(0.2)
    acts = list(range(8)) + [8, 9, 0x80, 0xFF]
    words = []
    problems = []
    for status in (0x0002, 0x0040):
        run = execute(br, command_cycles(acts, status))
        words += reply_words(run)
        problems += run.problems
    ok = len(words) == 2 * (3 * len(acts) + 2) and all(w == 0x1000 for w in words) and not problems
    report("3.5b", "Jumper closed: unsigned commands do nothing", ok,
           "%d upstream-style command frames (door closed and 'opening'): %d replies, all 00 10: %s. %s"
           % (2 * len(acts), len(words), all(w == 0x1000 for w in words), summarize(problems)))


def t3_6(br, a):
    name = "Signed commands that must be refused"
    if not need_key("3.6", name):
        return
    br.jumper(True)
    br.sleep(0.2)
    errs = []
    seen = []

    def attempt(label, want, fn):
        ex = Exchange(br)
        ccode, nonce = ex.challenge()
        code = fn(ex, nonce) if ccode == 0 else None
        words = ex.finish()
        seen.append("%s: %s" % (label, code_name(code)))
        if code != want or any(w != 0x1000 for w in words):
            errs.append("%s: got %s, want %s, words %r" % (label, code_name(code), AUTH_CODES[want], set(words)))
        return ex, nonce

    def flipped(ex, nonce):
        sig = bytearray(p256.sign_command(BENCH_KEY, nonce, 1, BENCH_SLOT))
        sig[40] ^= 0x04
        return ex.signed(nonce, 1, sig=bytes(sig))

    attempt("one bit of the signature flipped", 1, flipped)
    attempt("signed 'close', sent as 'open'", 1, lambda ex, n: ex.signed(n, 1, sign_as=2))
    stranger = p256.new_private_key()
    attempt("a key the Pico does not know", 1,
            lambda ex, n: ex.signed(n, 1, sig=p256.sign_command(stranger, n, 1, BENCH_SLOT)))
    attempt("a slot without a key", 3, lambda ex, n: ex.signed(n, 1, slot=199))
    attempt("command 5 (impulse), correctly signed", 4, lambda ex, n: ex.signed(n, 5))
    attempt("signature for another challenge", 2, lambda ex, n: ex.signed(bytes(16), 1))

    # replay: a good frame works once
    ex = Exchange(br)
    _, nonce = ex.challenge()
    sig = p256.sign_command(BENCH_KEY, nonce, 1, BENCH_SLOT)
    first = ex.signed(nonce, 1, sig=sig)
    ex.pump(br.now() + 300000)
    second = ex.signed(nonce, 1, sig=sig)
    words = ex.finish()
    seen.append("replay: %s then %s" % (code_name(first), code_name(second)))
    if first != 0 or second != 2 or [w for w in words if w != 0x1000] != [0x1001]:
        errs.append("replay: %s, %s, words %r" % (code_name(first), code_name(second), words))
    report("3.6", name, not errs, "%s; no command word in any reply. %s" % ("; ".join(seen), summarize(errs)))


def t3_7(br, a):
    name = "Verified command not fetched for 2.5 s"
    if not need_key("3.7", name):
        return
    br.jumper(True)
    br.sleep(0.2)
    res = []
    for wait_s in (2.5, 1.2):  # the second one is the control: fetched in time
        ex = Exchange(br)
        _, nonce = ex.challenge()
        ex.requests = False
        ex.pump(br.now() + 400000)  # the status requests already queued run out
        code = ex.signed(nonce, 1)
        ex.pump(br.now() + wait_s * 1e6)
        ex.requests = True
        words = ex.finish(0.5)
        res.append((code, [w for w in words if w != 0x1000]))
    ok = res[0] == (0, []) and res[1] == (0, [0x1001])
    report("3.7", name, ok,
           "'open' verified, broadcasts only for 2.5 s: expired, replies 00 10 (%s). Control with 1.2 s: delivered (%s)"
           % (res[0] == (0, []), res[1] == (0, [0x1001])))


def t3_8(br, a):
    name = "Signed command while the bus is silent"
    if not need_key("3.8", name):
        return
    br.jumper(True)
    br.sleep(0.2)
    ex = Exchange(br)
    _, nonce = ex.challenge()
    ex.polling = False
    ex.pump(br.now() + 4200000)
    code = ex.signed(nonce, 1)
    ex.polling = True
    words = ex.finish(0.5)
    ok = code == 5 and all(w == 0x1000 for w in words) and len(words) >= 5
    report("3.8", name, ok,
           "bus silent for 4.2 s, then a correctly signed 'open': result '%s' (want bus_down); "
           "all replies after the bus resumed 00 10: %s" % (code_name(code), all(w == 0x1000 for w in words)))


def t3_9(br, a):
    name = "20 signed commands in a row"
    if not need_key("3.9", name):
        return
    br.jumper(True)
    br.sleep(0.2)
    ex = Exchange(br)
    expected = []
    codes = []
    for k in range(20):
        cmd = 1 + (k & 1)
        ccode, nonce = ex.challenge()
        codes.append(ex.signed(nonce, cmd) if ccode == 0 else None)
        expected.append(WORD_OF[cmd])
        ex.pump(br.now() + 150000)
    words = ex.finish()
    got = [w for w in words if w != 0x1000]
    ok = got == expected and all(c == 0 for c in codes) and not ex.run.problems
    report("3.9", name, ok,
           "%d of 20 results 'ok'; %d command words in %d replies, order and values identical: %s. %s"
           % (sum(1 for c in codes if c == 0), len(got), len(words), got == expected, summarize(ex.run.problems)))


def t3_10(br, a):
    name = "60 s of random bytes into GP5, jumper closed"
    if not need_key("3.10", name):
        return
    br.jumper(True)
    br.sleep(0.2)
    br.capture(0x1B)  # do not record the noise on the ESP line
    br.noise(CH_ESP, 60000, 0xBADC0DE)
    run = execute(br, cycles(1200, 50), settle=0.3)
    br.capture(0x1F)
    words = reply_words(run)
    # the link must still work afterwards
    ex = Exchange(br)
    ccode, nonce = ex.challenge()
    code = ex.signed(nonce, 1) if ccode == 0 else None
    after = ex.finish()
    ok = len(words) == 1200 and all(w == 0x1000 for w in words) and code == 0 and after.count(0x1001) == 1 \
        and not run.problems
    report("3.10", name, ok,
           "%d replies during the noise, all 00 10: %s; a signed command afterwards: %s, delivered: %s. %s"
           % (len(words), all(w == 0x1000 for w in words), code_name(code), after.count(0x1001) == 1,
              summarize(run.problems)))


def t3_11(br, a):
    name = "Jumper opened while a verified command is pending"
    if not need_key("3.11", name):
        return
    br.jumper(True)
    br.sleep(0.2)
    ex = Exchange(br)
    _, nonce = ex.challenge()
    ex.requests = False
    ex.pump(br.now() + 400000)
    code = ex.signed(nonce, 1)
    br.jumper(False)  # the command is verified and waits for the drive's next request
    ex.pump(br.now() + 300000)
    ex.requests = True
    words = ex.finish(0.5)
    br.jumper(True)
    br.sleep(0.2)
    ok = code == 0 and len(words) >= 5 and all(w == 0x1000 for w in words)
    report("3.11", name, ok,
           "'open' verified (%s), jumper opened before the drive asked: replies %s"
           % (code_name(code), " ".join("%04X" % w if w is not None else "?" for w in words[:8])))


def t4_verify(br, a):
    name = "Replies to the drive while core 1 checks a signature"
    if not need_key("4.4", name):
        return
    br.jumper(True)
    br.sleep(0.2)
    # ten more checks (five good, five bad signatures) at a 20 ms poll... the
    # Exchange polls at 50 ms; what counts is that every request inside a
    # check window is answered, and when.
    for k in range(10):
        ex = Exchange(br)
        ccode, nonce = ex.challenge()
        if ccode == 0:
            if k & 1:
                sig = bytearray(p256.sign_command(BENCH_KEY, nonce, 2, BENCH_SLOT))
                sig[3] ^= 1
                ex.signed(nonce, 2, sig=bytes(sig))
            else:
                ex.signed(nonce, 2)
        ex.finish(0.2)
    t = VERIFY_TIMING
    ok = t.delay.n >= 30 and not VERIFY_ERRORS and t.delay.lo >= 2700 and t.delay.hi <= 3300 \
        and (t.brk.n == 0 or (t.brk.lo >= 833 * 0.9 and t.brk.hi <= 833 * 1.1))
    report("4.4", name, ok,
           "%d requests fell into a signature check (%s ms each): all answered correctly: %s; "
           "delay after the request %s (limit 3000 +- 300); break %s. %s"
           % (t.delay.n, VERIFY_MS, not VERIFY_ERRORS, t.delay, t.brk, summarize(VERIFY_ERRORS)))


# ------------------------------------------------------------------- tier 4
def t4_loop(br, a):
    br.jumper(True)
    br.sleep(0.2)
    br.info(reset_loop_max=True)
    sends = cycles(400, 20)
    for k in range(40):
        sends.append((100000 + k * 200000 + 2000, CH_ESP, esp_command(4), 0))
    run = execute(br, sends)
    good, err = check_replies(run, lambda d, i: None, timing=False)
    checks = 0
    if BENCH_KEY is not None:  # and with signed commands going through
        for cmd in (1, 2, 1):
            ex = Exchange(br)
            ccode, nonce = ex.challenge()
            if ccode == 0 and ex.signed(nonce, cmd) == 0:
                checks += 1
            ex.finish(0.2)
    inf = br.info()
    ok = inf["loop_max_us"] < 5000 and 0 < inf["loop_max_us"] and (BENCH_KEY is None or checks == 3)
    report("4.3", "Longest main-loop pass", ok,
           "%d us over 400 cycles at 20 ms with ESP frames and status frames, and %d signed commands (limit 5000)"
           % (inf["loop_max_us"], checks))


def boot_analysis(br, label):
    """Reads the boot burst the bridge recorded right after reset."""
    br.sleep(0.4)
    fw = br.take(CH_FW_BUS)
    drv = br.take(CH_DRIVE)
    fw = [f for f in fw if f.t_start < 400000]
    drv = [f for f in drv if f.t_start < 400000]
    if not fw or not drv:
        return None
    first = fw[0]
    answered = [d for d in drv if d.t_end < first.t_start][-1]
    return dict(label=label, first_request_ms=drv[0].t_start / 1000.0, first_reply_ms=first.t_start / 1000.0,
                answered_request_ms=answered.t_start / 1000.0, requests=len(drv), replies=len(fw),
                data=hx(first.data))


def t4_watchdog(br, a):
    br.flush()
    run = execute(br, cycles(10, 50))
    good, _ = check_replies(run, default_reply, timing=False)
    t_cmd = time.time()
    br.stall()
    with br.lock:
        br.lock.wait_for(lambda: not br.alive, timeout=5.0)
    if br.alive:
        report("4.5", "Watchdog: core 0 stalled", False, "the board did not reset within 5 s")
        return
    t_gone = getattr(br, "t_lost", time.time()) - t_cmd
    br.reopen()
    t_back = br.t_opened - t_cmd
    inf = br.boot_info
    boot = boot_analysis(br, "watchdog reset")
    run = execute(br, cycles(10, 50))
    good2, err2 = check_replies(run, default_reply, timing=False)
    ok = bool(inf["watchdog_reboot"]) and boot is not None and boot["first_reply_ms"] < 100 and good2 == 10
    detail = ("USB serial dropped %.0f ms after the stall command (watchdog 250 ms); watchdog reset flag: %d; "
              % (t_gone * 1000, inf["watchdog_reboot"]))
    if boot:
        detail += ("first reply %.1f ms after the timer restarted (answers the request sent at %.1f ms, "
                   "requests every 12 ms from %.1f ms), so about %.0f ms after the stall; "
                   % (boot["first_reply_ms"], boot["answered_request_ms"], boot["first_request_ms"],
                      250 + boot["first_reply_ms"]))
    detail += "USB back after %.1f s; then %d/10 normal replies" % (t_back, good2)
    report("4.5", "Watchdog: bench command stalls core 0", ok, detail)
    if boot:
        report("4.4", "Reset to first reply", boot["first_reply_ms"] < 100,
               "after the watchdog reset: first reply starts %.1f ms after the RP2040 timer restarted "
               "(%d/%d boot requests answered). Not included: boot ROM and clock start-up before the timer "
               "runs, which the board cannot time itself."
               % (boot["first_reply_ms"], boot["replies"], boot["requests"]))
    else:
        report("4.4", "Reset to first reply", False, "no boot capture")


def t4_timing(br, a):
    t = TIMING
    if t.delay.n < 1000:
        run = execute(br, cycles(1000, 50))
        check_replies(run, default_reply)
    ok1 = t.delay.n >= 1000 and t.delay.lo >= 2700 and t.delay.hi <= 3300
    report("4.1", "End of request to start of our break", ok1, "%s; limit 3000 +- 300" % t.delay)
    ok2 = t.brk.n >= 1000 and t.brk.lo >= 833 * 0.9 and t.brk.hi <= 833 * 1.1
    report("4.2", "Break low time", ok2,
           "%s; limit 833 +- 10 %%. High time before the frame: %s (at least one bit, 52 us)" % (t.brk, t.mark))
    ok3 = t.bit.n and abs(t.bit.mean - BIT) / BIT < 0.01 and t.mark.lo >= 52
    report("4.2b", "Bit time of the reply (bridge measurement)", ok3,
           "mean %.3f us, per-frame min %.3f / max %.3f; nominal 52.083 +- 1 %%" % (t.bit.mean, t.bit.lo, t.bit.hi))


def listen(br, seconds):
    """Passive capture on the firmware's real pins: what arrives on GP1 (the bus),
    what the firmware sends on GP0 and on GP4. Nothing is transmitted by the bridge."""
    br.capture(0xF0)
    br.sleep(0.05)
    br.flush()
    for ch in (CH_PIN_RX, CH_PIN_TX, CH_PIN_ESP):
        br.take(ch)
    t_start = br.now()
    br.sleep(seconds)
    rx = br.take(CH_PIN_RX)
    tx = br.take(CH_PIN_TX)
    esp = br.take(CH_PIN_ESP)
    led = br.take_led()
    br.capture(0x1F)
    dur = (br.now() - t_start) / 1e6
    print("listened %.1f s: %d frames on GP1 (bus in), %d on GP0 (our replies), %d on GP4 (to ESP), LED edges %d, LED now %d"
          % (dur, len(rx), len(tx), len(esp), len(led), (br.gpio() >> 15) & 1))
    kinds = {}
    bc, rq, other_reply = [], [], Stats()
    brk = Stats()
    statuses = []
    for i, f in enumerate(rx):
        d = bytes(f.data)
        if f.break_us is not None:
            brk.add(f.break_us)
        ok = len(d) >= 3 and crc8(d) == 0
        if ok and d[0] == 0x00 and len(d) == 5:
            k = "broadcast"
            bc.append(f)
            st = d[2] | (d[3] << 8)
            if not statuses or statuses[-1] != st:
                statuses.append(st)
        elif is_request(d):
            k = "request to us (%s)" % is_request(d)
            rq.append(f)
        elif ok and d[0] == 0x80:
            k = "reply to the master (from another device on the bus)"
            if i and is_request(rx[i - 1].data):
                other_reply.add(f.t_start - rx[i - 1].t_end)
        elif ok:
            k = "valid frame, address %02X, %d bytes" % (d[0], len(d))
        else:
            k = "not a valid frame (%d bytes)" % len(d)
        kinds.setdefault(k, []).append(f)
    for k, fs in sorted(kinds.items(), key=lambda kv: -len(kv[1])):
        print("  %5d x %s   e.g. %s" % (len(fs), k, "; ".join(hx(f.data) for f in fs[:3])))
    if len(bc) > 1:
        gaps = [(bc[i + 1].t_start - bc[i].t_start) / 1000 for i in range(len(bc) - 1)]
        print("  broadcast period: min %.1f / mean %.1f / max %.1f ms" % (min(gaps), sum(gaps) / len(gaps), max(gaps)))
    if len(rq) > 1:
        gaps = [(rq[i + 1].t_start - rq[i].t_start) / 1000 for i in range(len(rq) - 1)]
        print("  request period:   min %.1f / mean %.1f / max %.1f ms" % (min(gaps), sum(gaps) / len(gaps), max(gaps)))
    if statuses:
        print("  status words seen: " + " ".join("%04X" % s for s in statuses[:20]))
    if brk.n:
        print("  break length on the bus: %s" % brk)
    if other_reply.n:
        print("  reply delay of the other device: %s" % other_reply)
    ours = Stats()
    k = 0
    wrong = 0
    for r in rq:
        while k < len(tx) and tx[k].t_start < r.t_end:
            k += 1
        if k < len(tx) and tx[k].t_start < r.t_end + 20000:
            ours.add(tx[k].t_start - r.t_end)
            if bytes(tx[k].data) != default_reply(bytes(r.data), 0):
                wrong += 1
    print("  our replies on GP0: %d of %d requests answered, %d with unexpected content; delay %s"
          % (ours.n, len(rq), wrong, ours))
    if tx:
        print("    e.g. %s" % "; ".join(hx(f.data) for f in tx[:3]))
    if esp:
        print("  status frames on GP4: e.g. %s" % "; ".join(hx(f.data) for f in esp[:3]))
    probs = br.check_health()
    if probs:
        print("  capture problems: %s" % probs)


TESTS = [
    ("2.1", t2_1), ("2.2", t2_2), ("2.3", t2_3), ("2.4", t2_4), ("2.5", t2_5), ("2.7", t2_7),
    ("3.1", t3_1), ("3.2", t3_2), ("3.3", t3_3), ("3.4", t3_4), ("3.5", t3_5), ("3.5b", t3_5b),
    ("3.6", t3_6), ("3.7", t3_7), ("3.8", t3_8), ("3.11", t3_11), ("3.9", t3_9), ("3.10", t3_10),
    ("4.3", t4_loop), ("4.4", t4_verify), ("2.6", t2_6), ("4.1", t4_timing), ("4.5", t4_watchdog),
]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", help="serial port of the Pico (default: auto)")
    ap.add_argument("--only", help="comma separated test ids, e.g. 2.1,3.5")
    ap.add_argument("--skip", help="comma separated test ids to skip", default="")
    ap.add_argument("--soak-min", type=float, default=30.0, help="length of soak test 2.6 in minutes")
    ap.add_argument("--periods", default="20,50,100", help="poll periods in ms for test 2.2")
    ap.add_argument("--json", help="write the results to this file")
    ap.add_argument("--listen", type=float, metavar="SECONDS",
                    help="only listen on the firmware's own pins (real bus on GP1); sends nothing")
    ap.add_argument("--make-key", action="store_true",
                    help="create the bench key (bench.key, include/bench_key.h) and exit")
    a = ap.parse_args()
    if a.make_key:
        make_bench_key()
        return 0
    if serial is None:
        sys.exit("pyserial is missing: run this with ~/.platformio/penv/bin/python")
    global BENCH_KEY
    BENCH_KEY = load_bench_key()
    a.periods = [int(x) for x in a.periods.split(",")]
    only = set(a.only.split(",")) if a.only else None
    skip = set(x for x in a.skip.split(",") if x)

    br = Bridge(a.port)
    inf = br.boot_info
    print("bridge v%d on %s, Pico time %.1f s, CMD_EN pin reads %d"
          % (inf["version"], br.ser.port, inf["now"] / 1e6, inf["cmd_en_pin"]))
    if inf["version"] < 2:
        print("This bench build is older than the tool: flash it again (tools/flash.sh bench).")
        br.close()
        return 2
    if BENCH_KEY is None and not a.listen:
        print("No bench key: the signed-command tests will fail. See --make-key.")
    boot = boot_analysis(br, "last reset")
    if boot:
        print("boot capture: first reply %.1f ms after the timer started (%d/%d requests answered)"
              % (boot["first_reply_ms"], boot["replies"], boot["requests"]))
    br.jumper(False)
    if a.listen:
        try:
            listen(br, a.listen)
        finally:
            br.close()
        return 0
    bad = br.wiring_check()
    if bad:
        print("WIRING CHECK FAILED, no signal on:\n  " + "\n  ".join(bad))
        br.close()
        return 2
    print("wiring check: all five bench wires carry signal")
    try:
        for tid, fn in TESTS:
            if only and tid not in only and not (tid == "4.1" and "4.2" in only):
                continue
            if tid in skip:
                continue
            try:
                fn(br, a)
            except BridgeError as e:
                report(tid, fn.__name__, False, "bench error: %s" % e)
                if not br.alive:
                    br.reopen()
    finally:
        try:
            br.jumper(False)
        except Exception:
            pass
        br.close()

    failed = [r for r in RESULTS if not r["ok"]]
    print("\n%d results, %d failed" % (len(RESULTS), len(failed)))
    if a.json:
        with open(a.json, "w") as f:
            json.dump(dict(time=time.strftime("%Y-%m-%d %H:%M:%S"), results=RESULTS), f, indent=1)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
