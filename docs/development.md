# Development notes

Bench set-up, test results, and how this firmware differs from the original spec and from upstream. The user guide is in the [README](../README.md).

Firmware for a Raspberry Pi Pico W (RP2040) that sits between a Hörmann garage door drive (HCP1 bus, UAP1 emulation) and an ESP32 running ESPHome. The Pico answers the drive's polls by itself; the ESP32 only reads status frames from it and can reboot freely.

**Status (2026-11-15): release build flashed and running on the real door, read-only wiring** (GP0/GP1 on the RS485 adapter, GP4 to ESP32 GPIO22; GP5 and `CMD_EN` open). The ESP32 runs `esphome/garagentor.yaml` and reported full door cycles to Home Assistant: Opening, Open, Closing, Closed. The loopback bench tiers 2 to 4 were skipped; the real drive was the test signal instead (see "Real door, first run").

**Signed commands (2026-12-19): release build on the real door, first commands from a phone accepted.** Open and close need the signature of a phone whose public key is compiled into the firmware; the unsigned command path is gone. The bench tiers for it were skipped again; see "Real door, signed commands". Not measured: the bus reply timing while a signature is checked.

The radio of the Pico W is never used: the project is built for the plain `pico` board (no wireless driver is linked), and the firmware drives the wireless chip's power-enable pin (GP23) low at start-up.

## Layout

| Path | Content |
| --- | --- |
| `include/config.h` | Every tunable value and pin |
| `lib/hcp1/` | Protocol logic without hardware: CRC, bus frame matcher, replies, ESP frames, command gate, challenge state, `Controller` |
| `lib/authcrypto/` | SHA-256, signature check, nonce source. No hardware either |
| `lib/micro-ecc/` | Pinned copy of micro-ecc v1.2, see `VENDORED.md` there |
| `src/main.cpp`, `src/bus_uart.cpp`, `src/esp_link.cpp` | Production firmware, core 0 |
| `src/auth_worker.cpp`, `src/auth_keys.h` | Signature check and random numbers on core 1, key table |
| `src/bench/` | Bench bridge on core 1, only in the `pico_bench` build |
| `test/test_hcp1/` | Host tests of the protocol and the controller (tier 1) |
| `test/test_auth/` | Host tests of `lib/authcrypto`, with vectors made by Python and OpenSSL |
| `test/test_link/` | Host test that compiles the ESPHome component and wires it to the controller |
| `tools/bench.py` | PC side of the bench bridge, tiers 2 to 4 |
| `tools/keys.py` | Phones' public keys: `authorized_keys.txt` and `include/authorized_keys.h` |
| `tools/phone_sim.py`, `tools/p256.py` | A phone on the PC, a mock of Home Assistant plus Pico, plain-Python ECDSA for both |
| `tools/flash.sh` | Build and flash through the BOOTSEL drive, no root needed |
| `esphome/` | ESPHome config and the `garagentor_pico` component |

## Commands

If `pio` is not on the `PATH`, a default PlatformIO install has it at `~/.platformio/penv/bin/pio`.

| Task | Command |
| --- | --- |
| Host tests | `pio test -e native` |
| Build bench / release | `pio run -e pico_bench` / `pio run -e pico_release` |
| Flash the bench build | `tools/flash.sh bench` |
| Flash the release build | `tools/flash.sh release`, with BOOTSEL held while plugging in |
| Bench tests, all | `~/.platformio/penv/bin/python tools/bench.py --json bench_results.json` |
| Bench tests, quick | `... tools/bench.py --soak-min 1` or `--only 2.1,3.5` |
| Bench key (once) | `... tools/bench.py --make-key`, then `tools/flash.sh bench` |
| Phones' keys | `tools/keys.py add NAME KEY`, `list`, `remove SLOT` |
| Test vectors | `python3 tools/gen_test_vectors.py` (needs the `cryptography` package) |
| ESPHome check | `esphome compile esphome/garagentor.yaml` (needs a `secrets.yaml`, see `esphome/secrets.example.yaml`) |

`pio run -t upload` needs a udev rule that gives `picotool` USB permission. `tools/flash.sh` copies the UF2 to the `RPI-RP2` drive instead.

## Wiring

### Final wiring

| Pico pin | Function | Connects to | Note |
| --- | --- | --- | --- |
| GP0 (pin 1) | UART0 TX | RS485 adapter RXD | Bus transmit |
| GP1 (pin 2) | UART0 RX, pull-up | RS485 adapter TXD | Measure the adapter's TXD level first: above 3.6 V it needs a divider (1 kΩ series, 2 kΩ to GND) |
| GP2 (pin 4) | Driver enable | not connected | High while transmitting; only for transceivers without automatic direction |
| GP4 (pin 6) | UART1 TX | ESP32 GPIO22 through 1 kΩ | Status frames |
| GP5 (pin 7) | UART1 RX, pull-up | ESP32 GPIO19 through 1 kΩ | Challenge requests and signed commands. Left out for read-only |
| GP6 (pin 9) | `CMD_EN`, pull-up | Not connected | Only read in builds with `-DUSE_CMD_JUMPER=1` (the bench build): jumper to GND (pin 8) = commands accepted. The release build is built with `USE_CMD_JUMPER=0` and ignores the pin |
| GP15 (pin 20) | Status LED | LED with 330 Ω to GND (pin 18) | On while the drive is broadcasting |
| VSYS (pin 39) | Power | Shared 5 V rail | Do not plug in USB while the 5 V rail is connected |
| GND (pin 38) | Ground | Common ground | |

The ESP32 must never be wired to RUN, the SWD pads or USB of the Pico.

### Bench wiring

Only the Pico, a USB cable and five jumper wires.

| From | To | Plays |
| --- | --- | --- |
| GP8 (pin 11) | GP1 (pin 2) | Drive talking |
| GP9 (pin 12) | GP0 (pin 1) | Drive listening |
| GP10 (pin 14) | GP5 (pin 7) | ESP32 sending commands |
| GP11 (pin 15) | GP4 (pin 6) | ESP32 receiving status frames |
| GP12 (pin 16) | GP6 (pin 9) | `CMD_EN` jumper |

## Flashing

- **Bench build:** `tools/flash.sh bench`. The first time, hold BOOTSEL while plugging in. Later the running bench build accepts the reboot request over USB.
- **Release build:** only with BOOTSEL held while plugging in. It has no USB stack, so after flashing nothing but the BOOTSEL button or the SWD pads can change the firmware. Check: replug without the button, no USB device may appear.

## How the bench works

In the bench build, core 1 runs a bridge. It sends frames as the drive (GP8) and as the ESP32 (GP10) with two PIO UART transmitters, plays the jumper on GP12, and records every edge on GP8, GP9, GP10, GP11 and GP15 with a microsecond timestamp from the RP2040 timer, taken in a GPIO interrupt on core 1. `tools/bench.py` schedules the frames on the Pico's clock and decodes the recorded edges into UART frames on the PC. All timing numbers are therefore measured on the board.

Core 0 runs the same code as the release build. The only differences are two hook calls per main loop pass (longest-pass measurement, stall request for the watchdog test) and the USB interrupt of the Arduino core.

Core 1 is shared in the bench build: the bridge's loop also calls the signature worker. While a signature is being checked (a few hundred ms), a 1 kHz timer interrupt on core 1 runs the bridge's send queue, so the simulated drive keeps polling. That makes test 4.4 possible: the timing of the replies of core 0 while core 1 is at full load.

The command tests sign with a bench key. `tools/bench.py --make-key` writes `bench.key` (private, stays on the PC) and `include/bench_key.h` (public). The bench build puts that key into slot 200; the release build never includes the file.

## Signed commands

### Division of work

| Where | What | Why there |
| --- | --- | --- |
| Core 0, `hcp1::Controller` | Frame decoding, the state of the one live challenge, every rule (lifetime, single use, open and close only, jumper, live bus), the command gate | Microseconds per pass, no waiting. All of it runs in the host tests |
| Core 1, `auth_worker.cpp` | Random nonces, SHA-256, ECDSA verification | A verification takes a few hundred ms; a nonce about 3 ms |
| Between them | Two mailboxes, each field with one writer, payload before flag | Core 0 never blocks: it asks and gets "not yet" |
| ESP32 | Carries hex strings between Home Assistant and the Pico | Holds no key |

Core 0 does not depend on core 1 in any way: when core 1 hangs, the bus goes on and commands are answered "not ready" after 3 s (`VERIFY_TIMEOUT_US`). The watchdog still watches core 0 only.

### Frames on the ESP link

Every frame, both directions: `55 cmd len data[len] chk`, `chk` = 8-bit sum of the bytes before it.

| Direction | cmd | Data | Meaning |
| --- | --- | --- | --- |
| Pico → ESP | `00` | lo hi | Door status word (as before) |
| ESP → Pico | `10` | none | Challenge request |
| Pico → ESP | `10` | code, nonce[16], lifetime in s | Challenge |
| ESP → Pico | `11` | nonce[16], key slot, command, signature[64] | Signed command |
| Pico → ESP | `11` | code, nonce[0..3] | Result |

Codes: 0 ok, 1 bad signature, 2 no challenge, 3 unknown key, 4 bad command, 5 bus down, 6 busy, 7 not ready. The signed message is `"GARAGENTOR-CMD-1"`, nonce, command, key slot (34 bytes), hashed with SHA-256.

The longest frame to the ESP is 22 bytes and is written into the 32-byte transmit FIFO in one go. The status frame always goes first. In a build with `USE_CMD_JUMPER=1` and the jumper open, the Pico neither parses nor answers anything. The release build has `USE_CMD_JUMPER=0` since 2026-12-19: the controller is told "jumper closed" all the time, so the wire on GP5 is the only switch. The protection is the signature; the jumper dates from the unsigned commands of the first version.

### Rules, in the order the controller applies them

1. A challenge request issues a new nonce and replaces the live challenge. While a signature is being checked it is answered "busy".
2. A signed command is checked against the live challenge: present, not older than 30 s, same nonce. Otherwise "no challenge", and a live challenge stays live.
3. From here the challenge is used up, whatever follows.
4. Command other than open or close: "bad command". Drive silent: "bus down". Neither costs a verification.
5. Core 1 verifies. Only "valid" is passed to the command gate, which applies its own rules again (jumper, live bus, 2 s expiry).

### Random numbers

The RP2040 has no hardware random number generator. `NonceSource` is a SHA-256 hash chain over raw bits of the ring oscillator (`rosc_hw->randombit`, one sample every 10 µs) and the sample times: 4096 bits before the first nonce, 256 more before each further one. A block of raw bits that looks stuck or strongly biased gets no credit, and without credit no nonce is issued, so a dead oscillator means "not ready" instead of predictable challenges. The nonce and the next pool state are different hashes of the old state.

What unpredictability is for: an attacker who controls the path to the phone and could predict a future challenge could hand it to the phone when the owner opens the door, keep the signature, and use it when the Pico issues that challenge. Quality of the oscillator bits on this board is an open point, see below.

### Keys

`tools/keys.py` keeps `authorized_keys.txt` and writes `include/authorized_keys.h`; both are outside git. Without the header the key table is empty. Keys are checked to be points on the curve by the tool and again at start-up on the chip. Slots keep their numbers when another slot is removed, because the slot number is part of what a phone signs.

### micro-ecc

Version 1.2 (2024-11-13), copied into `lib/micro-ecc`. The upstream repository received a large rewrite in late 2026 (v2.x); that is deliberately not used here. Only `uECC_verify` and `uECC_valid_public_key` are linked into the firmware. Verification handles public data only, so its timing leaks nothing.

### Differences to upstream on the ESP side

The `uapbridge_pic16` component is replaced by `garagentor_pico` in this repository. Status words map to the same state texts in the same order of checks, and the YAML keeps the entity names, so the entities in Home Assistant stay the same. Differences: link timeout 10 s instead of 60 s, no cover, switch, light or button platforms, and the two actions for the phones.

## Test results

| ID | Test | Result |
| --- | --- | --- |
| Tier 1 | Host tests, `pio test -e native` | **Pass (2026-12-19).** 56 tests in three programs. `test_hcp1` (38): the bus vectors as before, and for signed commands: both phones open and close, wrong key, wrong command, flipped bits, replay, expiry at 30 s ± 3 ms, newer challenge replaces older, verifier busy or stuck, jumper opened at every stage, drive silent, all 256 unsigned upstream commands ignored, 1 million random bytes with a verifier that accepts everything, 400 good frames with one byte changed. `test_auth` (11): SHA-256 and signatures against Python and OpenSSL, every single-bit flip of a signature and of a key, degenerate signatures, nonce source, health check. `test_link` (7): the ESPHome component's source wired to the controller, a phone signing on top, the link sensor with a clock that ticks between calls |
| Build | `-Wall -Wextra` | **Pass.** No warnings in project code, both builds |
| Tier 2 | Bus side, loopback bench | **Skipped.** Partly replaced by the real-door run below |
| Tier 3 | ESP link, loopback bench | **Not run.** `bench.py` was rewritten for signed commands on 2026-12-18 (3.4 to 3.11) without a board at hand; expect to debug the tool on its first run. The command path has never been exercised on the chip |
| 4.4 | Replies to the drive while core 1 checks a signature | **Not run.** New test, same caveat |
| Tier 4 | Timing, loopback bench | **Skipped.** Reply delay, break and longest loop pass were measured on the real door; watchdog and reset-to-first-reply were not |
| 5.1 | Release build does not enumerate on USB | **Pass.** After flashing, the Pico restarted and no USB device appeared (`lsusb`: none) |
| 5.2 | Release ELF has no USB or wireless symbols | **Pass.** 0 matches for `tud_`, `tusb`, `usbd`, `dcd_`, `cyw43`, `lwip`, `btstack`, `wifi`, `bluetooth`, `SerialUSB`, `reset_usb_boot`, `flash_range` (471 symbols in total) |
| 5.3 | Release build runs | **Pass.** After the release flash the ESPHome link sensor came back on and Home Assistant recorded a full door cycle |
| ESPHome | `esphome compile` (2026.10.2, ESP32, esp-idf) | **Pass** with the `garagentor_pico` component (2026-12-18). Not uploaded: the installed ESP32 still runs the config of 2026-11-15 |
| Builds | `pio run -e pico_release`, `-e pico_bench` | **Pass**, no warnings. Release: 24.7 kB without keys, 28.8 kB with two |

### Real door, first run (2026-11-15)

Pico GP0/GP1 on the M5Stack RS485 adapter, adapter on the drive, Pico powered from USB, bench build. Measured by the bridge on the Pico's own pins with `tools/bench.py --listen 60` (the bridge sends nothing in this mode).

| Quantity | Result |
| --- | --- |
| Drive's cycle | Broadcast and status request to 0x28 every 100 ms (87 to 111 ms). In between it scans other addresses; 0x28 itself is scanned about every 7 s |
| Requests answered | 607 of 607 in 60 s (599 status requests, 8 bus scans), all with the expected bytes |
| Reply delay | 2987 to 3000 µs after the request's last byte (mean 2991) |
| Our sync break | 832 to 834 µs |
| Drive's sync break | 928 to 932 µs low, then 1 to 2 ms before the data; about 1 ms pause between byte pairs |
| Status word | 0x0202 throughout (door closed; bit 0x0200 is not in the upstream bit list) |
| Status frames on GP4 | `55 00 02 02 02 5B` |
| Longest main-loop pass | 4306 µs (limit 5000) |
| Adapter echo | While the Pico transmits, GP1 shows 5 to 7 bytes of 0xFF instead of a clean echo. They are discarded |

**Bug found in this run, fixed and confirmed on the door (LED edges 0 in 30 s, one status frame per second):** the receive interrupt can stamp a broadcast a few microseconds after the main loop read its time, which made the bus look dead for one loop pass. Effect on the running board: GP15 blinks off for about 10 µs and an extra status frame goes to the ESP, a few times per second. No effect on the replies to the drive.

**Learned on the door:**

- Taking the Pico off the bus for about 7 s (a reflash) sets the drive's error bit (status 0x0212). A power cycle of the drive does not clear it; the next door movement does. The remotes kept working.
- The drive's cycle was 100 ms before and 90 ms after that interruption.
- `relay_state` ("Motor läuft" in the YAML) goes on when a movement starts and off 100 to 130 s later, long after the door has stopped. On this drive it is not "motor running"; it behaves like a run-on timer (light or option relay).

## Deviations

### From the spec document

- **Bench bridge receives by edge capture, not by PIO UART.** GP9 and GP11 are plain inputs; every edge is time-stamped and the PC decodes the bytes. This gives break length, reply delay and bit time directly. The two transmitters are PIO UARTs as specified.
- **Late replies are dropped.** A reply that could not start within 5 ms after it was due (`REPLY_MAX_LATE_US`) is not sent, so it cannot collide with the drive's next frame. Cannot happen while the main loop meets T3.
- **Interrupts are off during the sync break** (0.94 ms per reply, core 0), so the 833 µs and 104 µs are exact in every build.
- **GP23 is driven low** (wireless chip power enable on the Pico W). The spec only asked for no wireless driver in the build.
- **GP26..GP29 have their input buffers off** in addition to the pull-down, because GP29 sits at VSYS/3.
- **Bytes with a UART error on the ESP link** (framing, parity, break, overrun) are dropped and reset the frame parser.
- **`PIN_STATUS_LED`** instead of `PIN_LED`: the Arduino core already defines `PIN_LED`.
- **`platformio.ini`:** `-DPIO_FRAMEWORK_ARDUINO_NO_USB` removes the USB stack in the release build; `-Iinclude` was needed for the host tests.
- **Flashing** goes through the UF2 drive (`tools/flash.sh`), not `pio run -t upload`, because `picotool` needs a udev rule for USB access.
- **Bench build only:** when core 1 stops running, core 0 stops feeding the watchdog. Needed because the USB serial is serviced on core 1, and the Arduino core's reboot-to-bootloader request waits for a watchdog reset there.
- **Bench build only:** the USB interrupt of the Arduino core runs on core 0, so the bench build is not timing-identical to the release build. The release build has less interrupt load, not more.
- **Reset to first reply (T5)** can only be measured from the moment the RP2040 timer starts. The boot ROM and clock start-up before that are not visible to the board itself.
- **ESPHome YAML:** the template door sensor returns "unknown" while the link sensor is off. Without that, Home Assistant would keep showing the last door state when the Pico stops sending (see upstream note below).

### From upstream (`14yannick/hoermann_door`, commit `c1eb6b9`)

Checked against a local clone. Every constant, frame layout, CRC, checksum, action code and response word in sections 5 and 6 of the spec matches the source. Differences in behaviour:

| Topic | Upstream | This firmware |
| --- | --- | --- |
| Status frame interval | PIC16 sends every 5000 ms, on a timer only (the spec assumed "a fixed timer" without the value) | On change and every 1000 ms |
| Status frames with a dead bus | PIC16 keeps sending the last (or zero) status forever | Stops 3 s after the last broadcast, never sends before the first one |
| Bus frame sync | PIC16 syncs on the break (framing error) and reads the length nibble | 5-byte sliding window plus CRC, like `uapbridge_esp` |
| Bus scan match | PIC16 does not check the fourth byte; `uapbridge_esp` requires 0x80 | Requires 0x80 |
| Reply delay | PIC16: 3 to 4 ms (1 ms tick). `uapbridge_esp`: next 1 ms cycle | 3.0 ms from the receive interrupt of the last byte |
| Sync break | `uapbridge_esp` sends 0x00 at 9600 baud, 7 data bits = 833 µs low, 104 µs high | Same timing with the UART break bit |
| Command timeout | None: a stored command waits for the next poll forever | Dropped after 2 s |
| Commands with a dead bus or open jumper | Accepted | Ignored |
| Gap inside an ESP frame | No timeout | 20 ms resets the parser |
| ESP side, link loss | `uapbridge_pic16` reports the link down after 60 s without a frame, but keeps the last door state text | Same component, unchanged; the YAML works around it |

### Real door, signed commands (2026-12-19)

Release build with one phone key and `USE_CMD_JUMPER=0`, wire ESP32 GPIO19 to GP5 added, ESP32 on ESPHome 2026.12.1 with the component from this repository. Observed through Home Assistant, nothing measured on the pins.

| What | Result |
| --- | --- |
| Challenge request through Home Assistant | Answered with a nonce, lifetime 30 s. So core 1 starts in the release build, the oscillator bits pass the health check, and the ESP link works in both directions |
| Signed commands from a phone (Android keystore, through Nabu Casa) | Three sent, three answered `ok`: open, close, close. The door started moving less than a second after the call |
| Drive during and after the commands | No error bit, status frames once a second throughout |
| `close` while the door is opening | The drive stops. A second `close` closes it |
| Pico off the bus for flashing | The drive shows error 7 and keeps its error bit until the next door movement |

**Bug found in this run, fixed and confirmed on the door:** the link sensor of the ESPHome component went off and on with every status frame. The timeout check compared a time read at the top of `loop()` with the time of the last frame, which is read later; when the millisecond ticked in between, the unsigned difference wrapped. The comparison is signed now, the clock of the test stub moves on between two calls, and `test_link` has a test for it. It is the same kind of mistake as the one found on 2026-11-15 in the Pico's main loop.

## Checked on the door

- **Reply delay.** 3 ms (from the PIC16 firmware) is accepted by the drive: 607 of 607 requests answered, no bus error.
- **Poll period.** The drive polls every 100 ms. About 7 s without replies sets its error bit until the next door movement.
- **Echo.** The adapter shows 0xFF bytes while the Pico transmits. They are discarded and cause no trouble.
- **Remotes.** The hand remotes kept working throughout.

## Not tested on the chip

- The time one signature verification takes on the RP2040, and the quality of the oscillator bits beyond "the health check accepts them". That signed commands work at all was seen on the door on 2026-12-19.
- The jumper option (`USE_CMD_JUMPER=1`): only the bench build has it, and the bench has not run.
- Whether the replies to the drive stay at 3.0 ms while core 1 verifies. Both cores share the flash cache and the bus; the expectation is a few microseconds of jitter at most, and bench test 4.4 measures it.
- The rewritten bench tool itself (`Exchange` in `bench.py`, bridge version 2 with the send queue in a timer interrupt).
- The watchdog reset and the time from reset to the first reply.

## Order of work for the bench run

The first run on hardware went straight to the door on 2026-12-19. The bench run is still worth doing for the timing under load.

1. A Pico on USB with the five bench wires. `tools/bench.py --make-key`, `tools/flash.sh bench`, then `tools/bench.py --soak-min 1`. Tests 3.5, 3.6 and 4.4 are the ones that matter for this change.
2. Look at the raw oscillator bits once (not built in): if 3.5 reports "not ready", the health check refused them.
3. Then the release build with the phones' keys goes back on the door's Pico.
