// Bus UART: UART0 through the Pico SDK, FIFOs off, one interrupt per byte.
#include "config.h"
#include "hardware/gpio.h"
#include "hardware/irq.h"
#include "hardware/sync.h"
#include "hardware/uart.h"
#include "hw.h"
#include "pico/platform.h"

#define BUS_UART uart0

namespace {

struct RxEntry {
  uint64_t t_us;
  uint8_t byte;
};
constexpr uint32_t RX_RING_SIZE = 64;  // power of two
RxEntry rx_ring[RX_RING_SIZE];
volatile uint32_t rx_head = 0;  // written by the interrupt only
volatile uint32_t rx_tail = 0;  // written by the main loop only
volatile bool tx_active = false;

constexpr uint32_t UART_ALL_ERRORS = UART_UARTDR_OE_BITS | UART_UARTDR_BE_BITS |
                                     UART_UARTDR_PE_BITS | UART_UARTDR_FE_BITS;

// T4: store byte and timestamp, nothing else. R4: always read the data
// register and clear the error flags, whatever was received.
void __not_in_flash_func(bus_rx_isr)() {
  uart_hw_t* hw = uart_get_hw(BUS_UART);
  const uint64_t t = now_us();
  while (!(hw->fr & UART_UARTFR_RXFE_BITS)) {
    const uint32_t dr = hw->dr;
    if (dr & UART_ALL_ERRORS) hw->rsr = 0;  // any write clears the error flags
    if (tx_active) continue;
    const uint32_t head = rx_head;
    const uint32_t next = (head + 1) & (RX_RING_SIZE - 1);
    if (next == rx_tail) continue;  // full: drop
    rx_ring[head].t_us = t;
    rx_ring[head].byte = (uint8_t)dr;
    rx_head = next;
  }
  hw->icr = UART_UARTICR_BITS;  // clear every interrupt source
}

// Bounded wait on a UART flag (R2).
bool wait_flag_clear(uart_hw_t* hw, uint32_t mask) {
  const uint64_t deadline = now_us() + BUS_TX_FLAG_TIMEOUT_US;
  while (hw->fr & mask) {
    if (now_us() > deadline) return false;
  }
  return true;
}

void spin_until(uint64_t t_us) {
  while (now_us() < t_us) {
  }
}

}  // namespace

void bus_uart_init() {
  gpio_init(PIN_BUS_DE);
  gpio_put(PIN_BUS_DE, 0);
  gpio_set_dir(PIN_BUS_DE, GPIO_OUT);

  uart_init(BUS_UART, BUS_BAUD);
  uart_set_format(BUS_UART, 8, 1, UART_PARITY_NONE);
  uart_set_hw_flow(BUS_UART, false, false);
  uart_set_fifo_enabled(BUS_UART, false);

  gpio_set_function(PIN_BUS_TX, GPIO_FUNC_UART);
  gpio_set_function(PIN_BUS_RX, GPIO_FUNC_UART);
  gpio_set_pulls(PIN_BUS_RX, true, false);
  gpio_disable_pulls(PIN_BUS_TX);

  uart_hw_t* hw = uart_get_hw(BUS_UART);
  irq_set_exclusive_handler(UART0_IRQ, bus_rx_isr);
  hw->icr = UART_UARTICR_BITS;
  hw->imsc = UART_UARTIMSC_RXIM_BITS;
  irq_set_enabled(UART0_IRQ, true);
}

bool bus_uart_pop(uint8_t* byte, uint64_t* rx_time_us) {
  const uint32_t tail = rx_tail;
  if (tail == rx_head) return false;
  *byte = rx_ring[tail].byte;
  *rx_time_us = rx_ring[tail].t_us;
  rx_tail = (tail + 1) & (RX_RING_SIZE - 1);
  return true;
}

void bus_uart_send(const uint8_t* frame, size_t len) {
  uart_hw_t* hw = uart_get_hw(BUS_UART);
  tx_active = true;
  gpio_put(PIN_BUS_DE, 1);

  // Sync break. Interrupts are off for these 0.94 ms so the two times are exact.
  const uint32_t irq_state = save_and_disable_interrupts();
  const uint64_t t0 = now_us();
  hw_set_bits(&hw->lcr_h, UART_UARTLCR_H_BRK_BITS);
  spin_until(t0 + BREAK_LOW_US);
  hw_clear_bits(&hw->lcr_h, UART_UARTLCR_H_BRK_BITS);
  spin_until(t0 + BREAK_LOW_US + BREAK_MARK_US);
  restore_interrupts(irq_state);

  bool ok = true;
  for (size_t i = 0; ok && i < len; i++) {
    ok = wait_flag_clear(hw, UART_UARTFR_TXFF_BITS);
    if (ok) hw->dr = frame[i];
  }
  // Until the last stop bit has left.
  wait_flag_clear(hw, UART_UARTFR_BUSY_BITS);
  gpio_put(PIN_BUS_DE, 0);

  // R5: drop whatever arrived while we were talking (echo included).
  irq_set_enabled(UART0_IRQ, false);
  while (!(hw->fr & UART_UARTFR_RXFE_BITS)) (void)hw->dr;
  hw->rsr = 0;
  hw->icr = UART_UARTICR_BITS;
  rx_tail = rx_head;
  tx_active = false;
  irq_set_enabled(UART0_IRQ, true);
}
