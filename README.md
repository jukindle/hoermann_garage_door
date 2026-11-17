# Hörmann garage door state in Home Assistant

Read the state of a Hörmann garage door drive (series 3, HCP1 bus) into Home Assistant, with two small boards:

- A **Raspberry Pi Pico** talks to the drive. It pretends to be a Hörmann UAP1 universal adapter and answers every poll of the drive by itself.
- An **ESP32 with ESPHome** listens to the Pico over one wire and reports to Home Assistant.

```mermaid
flowchart LR
    D[Hörmann drive<br>BUS socket] <-- RS485, HCP1 --> A[RS485 adapter]
    A <-- UART0 --> P[Pico<br>this firmware]
    P -- UART1, status frames --> E[ESP32<br>ESPHome]
    E -- Wi-Fi --> H[Home Assistant]
```

## Why two boards

The drive polls the UAP1 every 100 ms and expects an answer within a few milliseconds. If the answers stop for some seconds, the drive raises an error. An ESP32 that does this job alone drops off the bus every time it reboots, updates over the air or fights with its Wi-Fi.

Here the Pico does nothing but the bus. It has no network: the radio of a Pico W stays powered down, and the release build has no USB either, so its firmware can only be changed with the BOOTSEL button. The ESP32 can reboot or update whenever it likes; the drive does not notice.

## Status

- **Reading works** and runs on a real door (SupraMatic-type series 3 drive): Opening, Open, Closing, Closed, error and pre-warning arrive in Home Assistant.
- **Read-only as wired here.** The firmware contains a command path (open, close, light, ...), but it has only been tested on the PC, never on the chip. It is switched off unless you fit a jumper. See [Commands](#commands-untested).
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
| GP4 (pin 6) | Status frames out | ESP32 GPIO22, through 1 kΩ |
| GP15 (pin 20) | Status LED | LED and 330 Ω to GND. Optional |
| VSYS (pin 39) | Power | 5 V |
| GND (pin 38) | Ground | Common ground of everything |

Leave GP5 and GP6 unconnected. That keeps the installation read-only.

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
pio test -e native          # optional: 28 protocol tests on the PC
pio run -e pico_release     # build
```

Then put the firmware on the board:

1. Hold the **BOOTSEL** button and plug the Pico into the PC. A drive called `RPI-RP2` appears.
2. Copy `.pio/build/pico_release/firmware.uf2` onto that drive. On Linux, `tools/flash.sh release` builds and copies in one go.
3. The Pico restarts with the new firmware. No USB device appears any more; that is intended.

To update later, repeat the same steps. Holding BOOTSEL while plugging in always works.

**Optional, for a first check on the door:** `tools/flash.sh bench` flashes a build with USB and a logic-analyser function. With the Pico on the door and on USB, `python tools/bench.py --listen 60` (needs `pyserial`) shows the frames of the drive, the replies and their timing. Flash the release build afterwards. Details are in [docs/development.md](docs/development.md).

## Step 3: ESPHome

The config is [esphome/garagentor.yaml](esphome/garagentor.yaml). It uses the `uapbridge_pic16` component of [14yannick/hoermann_door](https://github.com/14yannick/hoermann_door), because the Pico speaks the same frames as that project's PIC16 board.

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
  tx_pin: GPIO19   # required by the component, no wire in the read-only install
  baud_rate: 19200

uapbridge_pic16:
  id: garage_door_comp
  uart_id: uart_bus
  pic16_version: 2
```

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

## Good to know

- **A drive that has never had a UAP1** may first have to find it with its bus scan. This was not needed here, because the drive already knew a UAP1 emulation; check the manual of your drive or the upstream project.
- **Error after an interruption.** When the Pico is off the bus for about 7 s (for example while flashing), the drive sets its error flag. Power-cycling the drive does not clear it; the next door movement does. The hand remotes keep working the whole time.
- **"Motor läuft" is not "motor running" on this drive.** The flag turns on when a movement starts and off 100 to 130 s later, long after the door has stopped. It behaves like the run-on timer of the light or option relay. Rename or remove it if it is of no use to you.
- **Link lost.** When the drive stops broadcasting, the Pico stops sending status frames after 3 s. The ESPHome component reports the link as down after 60 s; until then Home Assistant shows the last state.
- **Timing measured on the door:** the drive polls every 100 ms; the Pico answers 3.0 ms after the request; 607 of 607 requests were answered in a 60 s recording.

## Commands (untested)

The firmware accepts command frames from the ESP32 on GP5 (open, close, stop, venting, light, impulse), but only while a jumper connects GP6 to GND. Without the jumper every byte from the ESP32 is discarded. Commands also expire after 2 s and are refused while the drive is silent.

This path passed the tests on the PC and has never been run on the chip or against a drive. If you want it, bench-test it first ([docs/development.md](docs/development.md)), and remember that a moving garage door can hurt people. The YAML here has no cover and no buttons, so you would also have to add those from the upstream examples.

## Repository layout

| Path | Content |
| --- | --- |
| [src/](src/) | Pico firmware: main loop, bus UART, ESP link |
| [lib/hcp1/](lib/hcp1/) | Protocol logic without hardware access: CRC, frame matcher, replies, command gate |
| [include/config.h](include/config.h) | Every pin and timing value |
| [esphome/](esphome/) | ESPHome config and secrets template |
| [test/](test/) | Protocol tests that run on the PC |
| [tools/](tools/) | `flash.sh` and the bench tool `bench.py` |
| [src/bench/](src/bench/) | Bench bridge, only in the `pico_bench` build |
| [docs/development.md](docs/development.md) | Bench set-up, measurements, differences to upstream |

## Credits

Protocol knowledge and the ESPHome component come from [14yannick/hoermann_door](https://github.com/14yannick/hoermann_door) and its predecessor by stephan192 (MIT licence). The CRC table used as a test oracle in `test/` is copied from there.

Not affiliated with Hörmann. Use at your own risk.
