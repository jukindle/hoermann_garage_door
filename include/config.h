// Garagentor bus MCU - every tunable value and pin lives here (R8).
// Pure constants only: this header is also compiled into the host tests.
#pragma once
#include <stdint.h>

#ifndef BENCH_BRIDGE
#define BENCH_BRIDGE 0
#endif

// ---------------------------------------------------------------- bus (HCP1)
constexpr uint32_t BUS_BAUD = 19200;
// Reply starts this long after the last byte of the request arrived.
// 3 ms is what the upstream PIC16 firmware uses. Open point for the real door.
constexpr uint32_t REPLY_DELAY_US = 3000;
// A reply that could not start within this time after it was due is dropped,
// so a late reply never collides with the drive's next frame.
constexpr uint32_t REPLY_MAX_LATE_US = 5000;
// Sync break: line low, then line high, then the frame.
constexpr uint32_t BREAK_LOW_US = 833;
constexpr uint32_t BREAK_MARK_US = 104;
// "Bus alive" = a valid broadcast within this time.
constexpr uint32_t BUS_ALIVE_TIMEOUT_US = 3000000;
// Bound for every wait on a UART flag while transmitting (R2).
constexpr uint32_t BUS_TX_FLAG_TIMEOUT_US = 2000;

// ------------------------------------------------------------------ ESP link
constexpr uint32_t ESP_BAUD = 19200;
constexpr uint32_t ESP_STATUS_INTERVAL_US = 1000000;  // status frame at least this often
constexpr uint32_t ESP_FRAME_GAP_US = 20000;          // gap inside a frame resets the parser
constexpr uint32_t CMD_EXPIRY_US = 2000000;           // undelivered command is dropped
constexpr uint32_t CMD_EN_DEBOUNCE_US = 50000;        // jumper must be stable this long

// ----------------------------------------------------------- signed commands
// A challenge can be answered this long after it was issued. It covers the
// way to the phone and back (Home Assistant, Nabu Casa, mobile network).
constexpr uint32_t CHALLENGE_LIFETIME_US = 30000000;
// Core 1 must deliver its verdict on a signature within this time. A
// verification takes a fraction of a second.
constexpr uint32_t VERIFY_TIMEOUT_US = 3000000;
// Random number source (core 1): raw oscillator bits mixed in before the
// first nonce, and before every further one; time between two samples.
constexpr unsigned ENTROPY_BOOT_BITS = 4096;
constexpr unsigned ENTROPY_NONCE_BITS = 256;
constexpr uint32_t ENTROPY_SAMPLE_GAP_US = 10;

// ------------------------------------------------------------------ watchdog
constexpr uint32_t WATCHDOG_MS = 250;

// ---------------------------------------------------------------------- pins
constexpr unsigned PIN_BUS_TX = 0;    // UART0 TX -> RS485 adapter RXD
constexpr unsigned PIN_BUS_RX = 1;    // UART0 RX <- RS485 adapter TXD (pull-up)
constexpr unsigned PIN_BUS_DE = 2;    // driver enable, high while transmitting
constexpr unsigned PIN_ESP_TX = 4;    // UART1 TX -> ESP32 RX
constexpr unsigned PIN_ESP_RX = 5;    // UART1 RX <- ESP32 TX (pull-up, S5)
constexpr unsigned PIN_CMD_EN = 6;    // only with USE_CMD_JUMPER=1: jumper to GND = commands accepted (pull-up)
constexpr unsigned PIN_STATUS_LED = 15;      // high while the bus is alive
// Pico W only: power enable of the wireless chip. Driven low for good, so the
// radio stays powered down. (On a plain Pico this is the regulator mode pin
// and low is its default.)
constexpr unsigned PIN_RADIO_ON = 23;

// Bench bridge pins (core 1, bench build only).
constexpr unsigned PIN_BENCH_DRIVE_TX = 8;   // -> GP1
constexpr unsigned PIN_BENCH_DRIVE_RX = 9;   // <- GP0
constexpr unsigned PIN_BENCH_ESP_TX = 10;    // -> GP5
constexpr unsigned PIN_BENCH_ESP_RX = 11;    // <- GP4
constexpr unsigned PIN_BENCH_JUMPER = 12;    // -> GP6

constexpr uint32_t PINS_IN_USE =
    (1u << PIN_BUS_TX) | (1u << PIN_BUS_RX) | (1u << PIN_BUS_DE) | (1u << PIN_ESP_TX) |
    (1u << PIN_ESP_RX) | (1u << PIN_CMD_EN) | (1u << PIN_STATUS_LED) | (1u << PIN_RADIO_ON);
constexpr uint32_t PINS_BENCH =
    (1u << PIN_BENCH_DRIVE_TX) | (1u << PIN_BENCH_DRIVE_RX) | (1u << PIN_BENCH_ESP_TX) |
    (1u << PIN_BENCH_ESP_RX) | (1u << PIN_BENCH_JUMPER);
constexpr uint32_t PINS_ALL = 0x3FFFFFFFu;  // GP0..GP29
// Pins parked as inputs with pull-down (R6).
constexpr uint32_t PINS_UNUSED = PINS_ALL & ~PINS_IN_USE & ~(BENCH_BRIDGE ? PINS_BENCH : 0u);
