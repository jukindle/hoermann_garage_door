// Hardware layer of the bus MCU (core 0).
#pragma once
#include <stddef.h>
#include <stdint.h>

#include "hardware/timer.h"
#include "hcp1.h"

// 64-bit microseconds since boot. Inline so the receive interrupt needs no call
// into flash.
static inline uint64_t now_us() {
  uint32_t hi = timer_hw->timerawh;
  for (;;) {
    const uint32_t lo = timer_hw->timerawl;
    const uint32_t hi2 = timer_hw->timerawh;
    if (hi2 == hi) return ((uint64_t)hi << 32) | lo;
    hi = hi2;
  }
}

// ---- bus UART (UART0, FIFOs off, own receive interrupt)
void bus_uart_init();
// Next received byte with the time its receive interrupt ran. False when empty.
bool bus_uart_pop(uint8_t* byte, uint64_t* rx_time_us);
// Sync break + frame. Blocks about 4.1 ms. Everything received meanwhile is dropped.
void bus_uart_send(const uint8_t* frame, size_t len);

// ---- ESP link (UART1, polled)
void esp_link_init();
constexpr int ESP_RX_NONE = -1;
constexpr int ESP_RX_ERROR = -2;  // framing/parity/break/overrun: byte dropped
int esp_link_read();              // byte 0..255, or one of the above
bool esp_link_tx_idle();
void esp_link_write(const uint8_t* data, size_t len);  // only when esp_link_tx_idle()

// ---- signed commands (core 1, src/auth_worker.cpp)
// The controller's view of core 1. Its functions return at once.
hcp1::CryptoPort* auth_port();
// Body of core 1, called in an endless loop there.
void auth_worker_step();
