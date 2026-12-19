# Hörmann garage door in Home Assistant, opened only by your own phones

Read the state of a Hörmann garage door drive (series 3, HCP1 bus) into Home Assistant, and open and close the door from a phone app, with two small boards:

- A **Raspberry Pi Pico** talks to the drive. It pretends to be a Hörmann UAP1 universal adapter and answers every poll of the drive by itself. It also holds the public keys of the phones that may move the door, and checks their signatures.
- An **ESP32 with ESPHome** reports the door state to Home Assistant and passes signed commands from the phones to the Pico. It cannot move the door by itself, and neither can Home Assistant.

```mermaid
flowchart LR
    D[Hörmann drive<br>BUS socket] <-- RS485, HCP1 --> A[RS485 adapter]
    A <-- UART0 --> P[Pico<br>this firmware<br>public keys]
    P <-- UART1 --> E[ESP32<br>ESPHome]
    E <-- Wi-Fi --> H[Home Assistant]
    H <-- Nabu Casa --> M[Phone app<br>private key in hardware]
```

## Why two boards

The drive polls the UAP1 every 100 ms and expects an answer within a few milliseconds. If the answers stop for some seconds, the drive raises an error. An ESP32 that does this job alone drops off the bus every time it reboots, updates over the air or fights with its Wi-Fi.

Here the first processor core of the Pico does nothing but the bus. The second core, which was idle before, checks signatures; the bus loop never waits for it. The Pico has no network: the radio of a Pico W stays powered down, and the release build has no USB either, so its firmware and its key list can only be changed with the BOOTSEL button. The ESP32 can reboot or update whenever it likes; the drive does not notice.

## Status

- **Reading works** and runs on a real door (SupraMatic-type series 3 drive): Opening, Open, Closing, Closed, error and pre-warning arrive in Home Assistant.
- **Open and close by signed command works on the same door** since 2026-12-19: a phone opened and closed it through Home Assistant, and the drive reported no error. The timing of the bus replies while a signature is checked has not been measured yet. 56 tests on the PC pass, including one that runs the ESPHome component against the Pico's protocol code. It stays switched off until you add keys and a wire. See [Open and close from a phone](#open-and-close-from-a-phone).
- **Not for series 4 drives.** They use a different protocol (HCP2).

## What you need

| Part | Note |
| --- | --- |
| Raspberry Pi Pico or Pico W | The firmware is built for the plain Pico, so a Pico W works too and its radio stays off |
| RS485 to UART adapter, 3.3 V, with automatic direction switching | An M5Stack RS485 unit was used here. Adapters with a DE pin work too (GP2) |
| ESP32 dev board | Any board ESPHome supports |
| RJ12 plug or cable (6 pins) | For the BUS socket of the drive |
| 5 V supply | For Pico, ESP32 and adapter. The bus carries 24 V; a step-down converter from there also works |
| 1 kΩ resistor | In the wire between Pico and ESP32 |
| LED and 330 Ω resistor | Optional status light |

## Step 1: Wiring

### Drive to RS485 adapter

RJ12 socket of the drive, as documented by the [upstream project](https://github.com/14yannick/hoermann_door):

| RJ12 pin | Signal | Connects to |
| --- | --- | --- |
| 2 | 24 V DC | Only if you power the boards from the bus, through a step-down converter. Never directly to a board |
| 3 | GND | Adapter GND |
| 5 | RS485 B (DATA−) | Adapter B |
| 6 | RS485 A (DATA+) | Adapter A |

### Pico

| Pico pin | Function | Connects to |
| --- | --- | --- |
| GP0 (pin 1) | Bus transmit | Adapter RXD |
| GP1 (pin 2) | Bus receive | Adapter TXD |
| GP2 (pin 4) | Driver enable | Adapter DE, only if it has no automatic direction switching |
| GP4 (pin 6) | To the ESP32: status, answers | ESP32 GPIO22, through 1 kΩ |
| GP5 (pin 7) | From the ESP32: signed commands | ESP32 GPIO19, through 1 kΩ. Only for commands |
| GP15 (pin 20) | Status LED | LED and 330 Ω to GND. Optional |
| VSYS (pin 39) | Power | 5 V |
| GND (pin 38) | Ground | Common ground of everything |

Without the wire on GP5 the installation is read-only: nothing from the ESP32 reaches the Pico. Pulling that wire is the switch that turns phone control off.

If you want a separate switch, build with `-DUSE_CMD_JUMPER=1` in `platformio.ini`: commands then also need a jumper from GP6 (pin 9) to GND (pin 8), and with the jumper open the Pico discards every byte from the ESP32.

> [!WARNING]
> - The Pico's pins take 3.3 V only. Measure the adapter's TXD level before you connect it to GP1. If it is above 3.6 V, add a voltage divider (1 kΩ in series, 2 kΩ to GND).
> - Do not plug in the Pico's USB cable while VSYS is connected to the 5 V supply.
> - Do not wire the ESP32 to the Pico's RUN pin, SWD pads or USB. That would give the networked board a way to change the bus firmware.

## Step 2: Flash the Pico

The firmware is a [PlatformIO](https://platformio.org/) project on the Arduino-Pico core. The entry point is [src/main.cpp](src/main.cpp); there is no `.ino` file, and the Arduino IDE is not needed.

```bash
pip install platformio
git clone https://github.com/jukindle/hoermann_garage_door.git
cd hoermann_garage_door
pio test -e native          # optional: 56 tests on the PC
pio run -e pico_release     # build
```

A build without `authorized_keys.txt` contains no keys and refuses every command. To add phones, see [Open and close from a phone](#open-and-close-from-a-phone).

Then put the firmware on the board:

1. Hold the **BOOTSEL** button and plug the Pico into the PC. A drive called `RPI-RP2` appears.
2. Copy `.pio/build/pico_release/firmware.uf2` onto that drive. On Linux, `tools/flash.sh release` builds and copies in one go.
3. The Pico restarts with the new firmware. No USB device appears any more; that is intended.

To update later, repeat the same steps. Holding BOOTSEL while plugging in always works.

**Optional, for a first check on the door:** `tools/flash.sh bench` flashes a build with USB and a logic-analyser function. With the Pico on the door and on USB, `python tools/bench.py --listen 60` (needs `pyserial`) shows the frames of the drive, the replies and their timing. Flash the release build afterwards. Details are in [docs/development.md](docs/development.md).

## Step 3: ESPHome

The config is [esphome/garagentor.yaml](esphome/garagentor.yaml). It uses the component in [esphome/components/garagentor_pico](esphome/components/garagentor_pico), which reads the Pico's status frames and passes challenge requests and signed commands through. The entity names and states are those of the `uapbridge` component of [14yannick/hoermann_door](https://github.com/14yannick/hoermann_door), which this installation used before.

1. Copy `esphome/secrets.example.yaml` to `esphome/secrets.yaml` and fill in Wi-Fi, API key and OTA password.
2. Adjust `name`, `board` and the entity names (they are German) to taste.
3. Flash the ESP32:

```bash
esphome run esphome/garagentor.yaml
```

The part that matters:

```yaml
uart:
  id: uart_bus
  rx_pin: GPIO22   # <- Pico GP4
  tx_pin: GPIO19   # -> Pico GP5 (no wire in a read-only install)
  baud_rate: 19200

garagentor_pico:
  id: pico
  uart_id: uart_bus
```

The config has no cover and no buttons. It offers two actions to Home Assistant, `esphome.garagentor_get_challenge` and `esphome.garagentor_signed_command`, which the phone app calls.

## Step 4: Check

Plug the RJ12 cable into the drive and power the boards.

- **LED on GP15:** on as long as the drive is talking to the Pico.
- **ESPHome log:** the link sensor turns on and the status appears within a few seconds.
- **Home Assistant** adds the device with these entities:

| Entity | Meaning |
| --- | --- |
| Garagentor | Door open or closed (`garage_door`). Unknown while the Pico is silent |
| Garagentor Status | Text: Open, Closed, Opening, Closing, Stopped, Venting, Error |
| Garagentor Bus-MCU Verbindung | On while the ESP32 receives frames from the Pico |
| Garagentor Fehler | Error flag of the drive |
| Garagentor Vorwarnung | Pre-warning before a movement |
| Garagentor Motor läuft | Option relay of the drive, see below |
| Garagentor Letzter Befehl | The last signed command and its result, for example `open, key 0: ok` |

## Good to know

- **A drive that has never had a UAP1** may first have to find it with its bus scan. This was not needed here, because the drive already knew a UAP1 emulation; check the manual of your drive or the upstream project.
- **Error after an interruption.** When the Pico is off the bus for about 7 s (for example while flashing), the drive sets its error flag. Power-cycling the drive does not clear it; the next door movement does. The hand remotes keep working the whole time.
- **"Motor läuft" is not "motor running" on this drive.** The flag turns on when a movement starts and off 100 to 130 s later, long after the door has stopped. It behaves like the run-on timer of the light or option relay. Rename or remove it if it is of no use to you.
- **Link lost.** When the drive stops broadcasting, the Pico stops sending status frames after 3 s. The ESPHome component reports the link as down after 10 s (`link_timeout`); until then Home Assistant shows the last state.
- **Timing measured on the door:** the drive polls every 100 ms; the Pico answers 3.0 ms after the request; 607 of 607 requests were answered in a 60 s recording.

## Open and close from a phone

### How it works

1. Each phone makes a key pair in its hardware keystore. The private key never leaves the phone.
2. The public keys are compiled into the Pico's firmware, each in a numbered slot.
3. To move the door, the app asks for a challenge: 16 random bytes that the Pico makes up, valid for 30 seconds and for one attempt.
4. The phone signs the challenge together with the command and its slot number (ECDSA, P-256), and sends the signature back through Home Assistant and the ESP32.
5. The Pico checks the signature against the key in that slot. Only if it fits does the next reply to the drive carry "open" or "close".

The exact messages are in [docs/phone-protocol.md](docs/phone-protocol.md). That page is the specification for the app.

### What this protects against

| Somebody who ... | can | cannot |
| --- | --- | --- |
| takes over Home Assistant, the Nabu Casa account or the ESP32 | see the door state, block commands, delay a command a phone has just signed by up to 30 s | open or close the door |
| records a command on the way | nothing | use it again: every challenge works once |
| steals the Home Assistant token from a phone | the same as with Home Assistant | sign: the key is in the phone's hardware |
| holds an unlocked phone | open the door, unless the app asks for fingerprint or PIN per command | copy the key to another device |
| has the Pico in his hands | flash any firmware (BOOTSEL button) | |

The Pico accepts no other command. Upstream's unsigned command frames are ignored, and the light, venting and impulse functions of the UAP1 are not reachable.

### Set it up

1. **Wire:** ESP32 GPIO19 through 1 kΩ to Pico GP5.
2. **Keys:** in the app, copy the public key. On the PC:

   ```bash
   tools/keys.py add julien MFkwEwYHKoZIzj0C...   # prints the slot number, e.g. 0
   tools/keys.py list
   ```

   Enter the slot number in the app. The list is kept in `authorized_keys.txt` (not in git).
3. **Flash the Pico** with the release build ([Step 2](#step-2-flash-the-pico)). A key takes effect only now, and only somebody at the board can do it.
4. **Flash the ESP32** with the config of this repository.
5. **Try it** without the app, with a software key on the PC:

   ```bash
   python3 tools/phone_sim.py keygen laptop        # then: tools/keys.py add laptop <key>, flash the Pico
   HA_TOKEN=... python3 tools/phone_sim.py open --key laptop.key --slot 2 --url http://homeassistant.local:8123
   ```

   Remove that slot again afterwards (`tools/keys.py remove 2`, flash): a key in a file is weaker than one in a phone.

To take a phone out (lost, sold): `tools/keys.py remove <slot>` and flash the Pico. The other phones keep their slots.

### Before you rely on it

> [!WARNING]
> This part has run on one door, for one day. The bench test that measures whether the replies to the drive stay on time while a signature is being checked has not been run ([docs/development.md](docs/development.md)). A moving garage door can hurt people; open and close it from where you can see it until you trust the installation.

Two things to expect: taking the Pico off the bus (for flashing) makes the drive show error 7 until the door has been moved once. And a "close" while the door is opening only stops it; a second "close" closes it.

## Repository layout

| Path | Content |
| --- | --- |
| [src/](src/) | Pico firmware: main loop, bus UART, ESP link, signature worker on core 1 |
| [lib/hcp1/](lib/hcp1/) | Protocol logic without hardware access: CRC, frame matcher, replies, command gate, challenge handling |
| [lib/authcrypto/](lib/authcrypto/) | SHA-256, signature check, random challenges |
| [lib/micro-ecc/](lib/micro-ecc/) | Elliptic curve code, a pinned copy of micro-ecc v1.2 |
| [include/config.h](include/config.h) | Every pin and timing value |
| [esphome/](esphome/) | ESPHome config, the `garagentor_pico` component and a secrets template |
| [test/](test/) | Tests that run on the PC: protocol, cryptography, and both boards' code wired together |
| [tools/](tools/) | `flash.sh`, `keys.py` (phones' keys), `phone_sim.py` (a phone on the PC and a mock server), the bench tool `bench.py` |
| [docs/phone-protocol.md](docs/phone-protocol.md) | What the phone app has to do |
| [src/bench/](src/bench/) | Bench bridge, only in the `pico_bench` build |
| [docs/development.md](docs/development.md) | Bench set-up, measurements, differences to upstream |

## Credits

Protocol knowledge comes from [14yannick/hoermann_door](https://github.com/14yannick/hoermann_door) and its predecessor by stephan192 (MIT licence). The CRC table used as a test oracle in `test/` is copied from there. The signature check uses [micro-ecc](https://github.com/kmackay/micro-ecc) by Kenneth MacKay (BSD 2-clause licence).

Not affiliated with Hörmann. Use at your own risk.
