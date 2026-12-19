// ESP link: UART1, 19200 8N1, hardware FIFOs on, polled from the main loop.
// The 32-byte receive FIFO covers the longest main loop pass (about 4.1 ms =
// 8 bytes) with a wide margin. A frame is written into the empty transmit FIFO
// in one go, so no frame to the ESP may be longer than 32 bytes.
#include "config.h"
#include "hardware/gpio.h"
#include "hardware/uart.h"
#include "hw.h"

#define ESP_UART uart1

static_assert(hcp1::ESP_TX_FRAME_MAX <= 32, "frame longer than the transmit FIFO");

void esp_link_init() {
  uart_init(ESP_UART, ESP_BAUD);
  uart_set_format(ESP_UART, 8, 1, UART_PARITY_NONE);
  uart_set_hw_flow(ESP_UART, false, false);
  uart_set_fifo_enabled(ESP_UART, true);
  uart_get_hw(ESP_UART)->imsc = 0;  // no interrupts on this UART

  gpio_set_function(PIN_ESP_TX, GPIO_FUNC_UART);
  gpio_set_function(PIN_ESP_RX, GPIO_FUNC_UART);
  gpio_set_pulls(PIN_ESP_RX, true, false);  // S5: a missing wire reads as idle
  gpio_disable_pulls(PIN_ESP_TX);
}

int esp_link_read() {
  uart_hw_t* hw = uart_get_hw(ESP_UART);
  if (hw->fr & UART_UARTFR_RXFE_BITS) return ESP_RX_NONE;
  const uint32_t dr = hw->dr;  // R4: always read
  if (dr & (UART_UARTDR_OE_BITS | UART_UARTDR_BE_BITS | UART_UARTDR_PE_BITS |
            UART_UARTDR_FE_BITS)) {
    hw->rsr = 0;
    return ESP_RX_ERROR;
  }
  return (int)(dr & 0xFF);
}

bool esp_link_tx_idle() {
  return (uart_get_hw(ESP_UART)->fr & UART_UARTFR_TXFE_BITS) != 0;
}

void esp_link_write(const uint8_t* data, size_t len) {
  uart_hw_t* hw = uart_get_hw(ESP_UART);
  for (size_t i = 0; i < len; i++) {
    if (hw->fr & UART_UARTFR_TXFF_BITS) return;  // cannot happen with an empty FIFO
    hw->dr = data[i];
  }
}
