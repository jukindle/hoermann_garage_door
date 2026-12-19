// Garagentor bus MCU - production firmware, core 0.
//
// Emulates a Hörmann UAP1 on the HCP1 bus and mirrors the door status to an
// ESP32 over a plain UART. All protocol logic is in lib/hcp1; this file only
// moves bytes and time between the hardware and hcp1::Controller.
//
// Open and close commands come from the ESP32 too, but only with a signature
// of an authorised phone. Checking it is slow and runs on core 1
// (auth_worker.cpp); this loop only passes the bytes on and asks for the verdict.
//
// There is deliberately nothing here that could change the firmware or its
// behaviour at run time (S7): no flash writes, no settings, no bootloader
// entry, no debug commands.
#include <Arduino.h>

#include "bench/bench_hooks.h"
#include "config.h"
#include "hardware/gpio.h"
#include "hardware/watchdog.h"
#include "hcp1.h"
#include "hw.h"

#ifndef USE_CMD_JUMPER
#error "Set USE_CMD_JUMPER to 0 or 1 in platformio.ini"
#endif

static hcp1::Controller ctrl(auth_port());

static void pins_init() {
  // Wireless chip (Pico W): hold its power enable low, forever.
  gpio_init(PIN_RADIO_ON);
  gpio_put(PIN_RADIO_ON, 0);
  gpio_set_dir(PIN_RADIO_ON, GPIO_OUT);

  // R6: park everything that is not used.
  for (unsigned pin = 0; pin < 30; pin++) {
    if (!(PINS_UNUSED & (1u << pin))) continue;
    gpio_init(pin);
    gpio_set_dir(pin, GPIO_IN);
    gpio_set_pulls(pin, false, true);
    // GP26..GP29 can sit at analogue levels (GP29 = VSYS/3): input buffer off.
    if (pin >= 26) gpio_set_input_enabled(pin, false);
  }

  gpio_init(PIN_CMD_EN);
  gpio_set_dir(PIN_CMD_EN, GPIO_IN);
  gpio_set_pulls(PIN_CMD_EN, true, false);

  gpio_init(PIN_STATUS_LED);
  gpio_put(PIN_STATUS_LED, 0);
  gpio_set_dir(PIN_STATUS_LED, GPIO_OUT);
}

void setup() {
  pins_init();
  bus_uart_init();
  esp_link_init();
  watchdog_enable(WATCHDOG_MS, true);
}

void loop() {
  watchdog_update();  // R3: the only place the watchdog is fed
  uint64_t now = now_us();
  bench_loop_hook(now);

  // 1. Bus bytes from the receive interrupt.
  uint8_t byte;
  uint64_t rx_time;
  while (bus_uart_pop(&byte, &rx_time)) ctrl.on_bus_byte(byte, rx_time);
  now = now_us();  // not older than any byte just handled

  // 2. A reply that is due goes first. Everything below takes microseconds,
  //    so the loop comes back here in time; the last stretch is a busy wait.
  if (ctrl.reply_pending()) {
    const uint64_t due = ctrl.reply_due_us();
    if (now + 200 >= due) {
      while ((now = now_us()) < due) {
      }
      uint8_t frame[hcp1::BUS_REPLY_MAX];
      const size_t len = ctrl.build_reply(now, frame);
      if (len) bus_uart_send(frame, len);
      ctrl.on_tx_done();
      return;
    }
  }

  // 3. Jumper (if the build has one), command expiry, LED.
#if USE_CMD_JUMPER
  ctrl.tick(!gpio_get(PIN_CMD_EN), now);
#else
  ctrl.tick(true, now);
#endif
  gpio_put(PIN_STATUS_LED, ctrl.bus_alive(now));

  // 4. Bytes from the ESP. Always drained; the controller discards them while
  //    the jumper is open. At most one FIFO's worth per pass.
  for (int n = 0; n < 32; n++) {
    const int rx = esp_link_read();
    if (rx == ESP_RX_NONE) break;
    if (rx == ESP_RX_ERROR) {
      ctrl.on_esp_error();
    } else {
      ctrl.on_esp_byte((uint8_t)rx, now);
    }
  }

  // 5. One frame to the ESP: the door status first, then answers to the phone.
  if (esp_link_tx_idle()) {
    uint8_t frame[hcp1::ESP_TX_FRAME_MAX];
    const size_t len = ctrl.poll_status_frame(now, frame) ? hcp1::ESP_STATUS_FRAME_LEN
                                                           : ctrl.poll_auth_frame(frame);
    if (len) esp_link_write(frame, len);
  }
}
