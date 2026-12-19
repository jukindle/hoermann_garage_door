// Bench bridge (core 1). Compiled only with BENCH_BRIDGE=1 (S9).
//
// Plays the door drive and the ESP32 on spare pins and records every edge on
// the lines between itself and the firmware under test, with a microsecond
// timestamp taken on the board. The PC (tools/bench.py) decodes the edges, so
// all timing is measured here and not through USB.
//
//   GP8  -> GP1   drive transmits        (PIO UART TX)      capture channel 0
//   GP9  <- GP0   drive listens          (edge capture)     capture channel 1
//   GP10 -> GP5   ESP32 transmits        (PIO UART TX)      capture channel 2
//   GP11 <- GP4   ESP32 listens          (edge capture)     capture channel 3
//   GP12 -> GP6   CMD_EN jumper: driven low = closed, high impedance = open
//   GP15          status LED of the firmware                capture channel 4
//
// PC -> bridge:  A5 cmd len payload[len] sum   (sum over cmd, len, payload)
// bridge -> PC:  5A type len payload[len]
#include "config.h"

#if BENCH_BRIDGE

#include <Arduino.h>

#include <initializer_list>

#include "bench_hooks.h"
#include "hardware/clocks.h"
#include "hardware/gpio.h"
#include "hardware/irq.h"
#include "hardware/pio.h"
#include "hardware/structs/iobank0.h"
#include "hardware/structs/sio.h"
#include "hardware/timer.h"
#include "hardware/watchdog.h"
#include "hw.h"
#include "pico/platform.h"
#include "pico/time.h"

namespace {

constexpr uint8_t BRIDGE_VERSION = 2;  // 2: sends go on during a signature check

enum : uint8_t {
  CMD_INFO = 1,     // flags(bit0: reset loop maximum)
  CMD_SEND = 2,     // ch, break_us u16, at_us u64 (0 = now), data...
  CMD_JUMPER = 3,   // 0 = open, 1 = closed
  CMD_STREAM = 4,   // 0 = off, 1 = on
  CMD_NOISE = 5,    // ch, duration_ms u32, seed u32
  CMD_STALL = 6,    // stall core 0 (watchdog test)
  CMD_CAPTURE = 7,  // channel mask
  CMD_GPIO = 8,     // report the raw level of all pins (wiring check)
};

// ---- shared with core 0 (bench_loop_hook)
volatile uint32_t loop_max_us = 0;
volatile bool stall_request = false;
volatile uint32_t core1_heartbeat = 0;  // incremented by loop1
uint64_t loop_last_us = 0;              // core 0 only
uint32_t heartbeat_seen = 0;            // core 0 only
uint64_t heartbeat_change_us = 0;       // core 0 only
constexpr uint32_t CORE1_DEAD_US = 1500000;

// ---- edge capture
constexpr unsigned NUM_CH = 8;
// Channels 0..4 are the bridge's own lines and the LED. Channels 5..7 watch the
// firmware's real UART pins directly (no wire needed): used to listen on the
// real bus. They are off until the PC enables them.
const uint8_t ch_pin[NUM_CH] = {PIN_BENCH_DRIVE_TX, PIN_BENCH_DRIVE_RX, PIN_BENCH_ESP_TX,
                                PIN_BENCH_ESP_RX, PIN_STATUS_LED, PIN_BUS_RX, PIN_BUS_TX,
                                PIN_ESP_TX};
struct Edge {
  uint32_t t;
  uint8_t flags;  // bits 0..2 channel, bit 7 level
};
constexpr uint32_t RING = 4096;
Edge ring[RING];
volatile uint32_t ring_head = 0;  // interrupt
volatile uint32_t ring_tail = 0;  // loop1
volatile uint32_t ring_dropped = 0;

inline void __not_in_flash_func(push_edge)(uint32_t t, uint8_t flags) {
  const uint32_t head = ring_head;
  const uint32_t next = (head + 1) & (RING - 1);
  if (next == ring_tail) {
    ring_dropped = ring_dropped + 1;
    return;
  }
  ring[head].t = t;
  ring[head].flags = flags;
  ring_head = next;
}

// Captured pins are GP0..GP15: two status registers.
void __not_in_flash_func(edge_isr)() {
  const uint32_t t = timer_hw->timerawl;
  const uint32_t st0 = io_bank0_hw->proc1_irq_ctrl.ints[0];
  const uint32_t st1 = io_bank0_hw->proc1_irq_ctrl.ints[1];
  io_bank0_hw->intr[0] = st0;
  io_bank0_hw->intr[1] = st1;
  const uint32_t levels = sio_hw->gpio_in;
  for (unsigned ch = 0; ch < NUM_CH; ch++) {
    const unsigned pin = ch_pin[ch];
    const uint32_t ev = ((pin < 8 ? st0 : st1) >> (4 * (pin & 7))) & 0xC;  // 4 = fall, 8 = rise
    if (!ev) continue;
    const uint8_t level = (levels >> pin) & 1;
    if (ev == 0xC) {  // both since the last interrupt: the line ends at "level"
      push_edge(t, (uint8_t)(ch | (level ? 0x00 : 0x80)));
      push_edge(t, (uint8_t)(ch | (level ? 0x80 : 0x00)));
    } else {
      push_edge(t, (uint8_t)(ch | ((ev & 0x8) ? 0x80 : 0x00)));
    }
  }
}

void set_capture_mask(uint8_t mask) {
  for (unsigned ch = 0; ch < NUM_CH; ch++) {
    gpio_set_irq_enabled(ch_pin[ch], GPIO_IRQ_EDGE_FALL | GPIO_IRQ_EDGE_RISE, (mask >> ch) & 1);
  }
}

// ---- PIO UART transmitters (the uart_tx program of pico-examples, 8N1)
const uint16_t uart_tx_instructions[] = {
    0x9fa0,  //  0: pull   block           side 1 [7]
    0xf727,  //  1: set    x, 7            side 0 [7]
    0x6001,  //  2: out    pins, 1
    0x0642,  //  3: jmp    x--, 2                 [6]
};
pio_program make_uart_tx_program() {
  pio_program p = {};
  p.instructions = uart_tx_instructions;
  p.length = 4;
  p.origin = -1;
  return p;
}
const pio_program uart_tx_program = make_uart_tx_program();

const uint8_t tx_pin[2] = {PIN_BENCH_DRIVE_TX, PIN_BENCH_ESP_TX};

void pio_uart_tx_init(uint sm, uint pin, uint offset, uint baud) {
  pio_sm_set_pins_with_mask(pio0, sm, 1u << pin, 1u << pin);
  pio_sm_set_pindirs_with_mask(pio0, sm, 1u << pin, 1u << pin);
  pio_gpio_init(pio0, pin);
  pio_sm_config c = pio_get_default_sm_config();
  sm_config_set_wrap(&c, offset, offset + 3);
  sm_config_set_sideset(&c, 2, true, false);
  sm_config_set_out_shift(&c, true, false, 32);
  sm_config_set_out_pins(&c, pin, 1);
  sm_config_set_sideset_pins(&c, pin);
  sm_config_set_fifo_join(&c, PIO_FIFO_JOIN_TX);
  sm_config_set_clkdiv(&c, (float)clock_get_hz(clk_sys) / (8.0f * (float)baud));
  pio_sm_init(pio0, sm, offset, &c);
  pio_sm_set_enabled(pio0, sm, true);
}

// ---- scheduled sends
struct Send {
  bool used;
  uint8_t ch;
  uint16_t break_us;
  uint8_t len;
  uint64_t at;
  uint8_t data[24];
};
constexpr unsigned QUEUE = 64;
Send queue[QUEUE];
uint32_t queue_errors = 0;

bool enqueue(uint8_t ch, uint16_t break_us, uint64_t at, const uint8_t* data, uint8_t len) {
  if (ch > 1 || len > sizeof(queue[0].data)) return false;
  for (auto& s : queue) {
    if (s.used) continue;
    s.ch = ch;
    s.break_us = break_us;
    s.len = len;
    s.at = at;
    memcpy(s.data, data, len);
    s.used = true;
    return true;
  }
  return false;
}

void run_queue() {
  const uint64_t now = time_us_64();
  Send* best = nullptr;
  for (auto& s : queue) {
    if (s.used && s.at <= now && (!best || s.at < best->at)) best = &s;
  }
  if (!best) return;
  const uint pin = tx_pin[best->ch];
  if (best->break_us) {
    gpio_set_outover(pin, GPIO_OVERRIDE_LOW);
    busy_wait_us_32(best->break_us);
    gpio_set_outover(pin, GPIO_OVERRIDE_NORMAL);
    busy_wait_us_32(104);
  }
  for (uint8_t i = 0; i < best->len; i++) pio_sm_put_blocking(pio0, best->ch, best->data[i]);
  best->used = false;
}

// The signature check shares this core in the bench build and keeps loop1
// busy for a few hundred ms. Meanwhile a 1 kHz timer interrupt on this core
// runs the send queue, so the simulated drive keeps polling and the replies
// of core 0 can be measured while core 1 is at full load.
volatile bool worker_busy = false;
repeating_timer_t queue_timer;
bool queue_timer_cb(repeating_timer_t*) {
  if (worker_busy) run_queue();
  return true;
}

// ---- noise
struct {
  bool active;
  uint8_t ch;
  uint64_t end;
  uint32_t rng;
} noise;

void run_noise() {
  if (!noise.active) return;
  if (time_us_64() >= noise.end) {
    noise.active = false;
    return;
  }
  while (!pio_sm_is_tx_fifo_full(pio0, noise.ch)) {
    uint32_t x = noise.rng;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    noise.rng = x;
    pio_sm_put(pio0, noise.ch, x >> 24);
  }
}

// ---- USB side
bool streaming = false;
uint64_t last_time_record = 0;
bool boot_reset_by_watchdog = false;

bool out_record(uint8_t type, const uint8_t* payload, uint8_t len) {
  if (Serial.availableForWrite() < (int)len + 3) return false;
  uint8_t hdr[3] = {0x5A, type, len};
  Serial.write(hdr, 3);
  if (len) Serial.write(payload, len);
  return true;
}

void put_u32(uint8_t* p, uint32_t v) { memcpy(p, &v, 4); }
void put_u64(uint8_t* p, uint64_t v) { memcpy(p, &v, 8); }
uint32_t get_u32(const uint8_t* p) {
  uint32_t v;
  memcpy(&v, p, 4);
  return v;
}
uint64_t get_u64(const uint8_t* p) {
  uint64_t v;
  memcpy(&v, p, 8);
  return v;
}

void send_info(bool reset_loop_max) {
  uint8_t p[24];
  p[0] = BRIDGE_VERSION;
  put_u64(p + 1, time_us_64());
  put_u32(p + 9, ring_dropped);
  put_u32(p + 13, loop_max_us);
  put_u32(p + 17, queue_errors);
  p[21] = boot_reset_by_watchdog;
  uint8_t levels = 0;
  for (unsigned ch = 0; ch < NUM_CH; ch++) levels |= (uint8_t)(gpio_get(ch_pin[ch]) << ch);
  p[22] = levels;
  p[23] = (uint8_t)(gpio_get(PIN_CMD_EN) ? 1 : 0);
  while (!out_record('I', p, sizeof p)) {
  }
  if (reset_loop_max) loop_max_us = 0;
}

void handle_command(uint8_t cmd, const uint8_t* p, uint8_t len) {
  switch (cmd) {
    case CMD_INFO:
      send_info(len >= 1 && (p[0] & 1));
      break;
    case CMD_SEND:
      if (len < 11 || !enqueue(p[0], (uint16_t)(p[1] | (p[2] << 8)), get_u64(p + 3), p + 11,
                               (uint8_t)(len - 11))) {
        queue_errors++;
      }
      break;
    case CMD_JUMPER:
      if (len >= 1 && p[0]) {
        gpio_put(PIN_BENCH_JUMPER, 0);
        gpio_set_dir(PIN_BENCH_JUMPER, GPIO_OUT);
      } else {
        gpio_set_dir(PIN_BENCH_JUMPER, GPIO_IN);
      }
      break;
    case CMD_STREAM:
      streaming = len >= 1 && p[0];
      break;
    case CMD_NOISE:
      if (len >= 9 && p[0] <= 1) {
        noise.ch = p[0];
        noise.end = time_us_64() + (uint64_t)get_u32(p + 1) * 1000;
        noise.rng = get_u32(p + 5) | 1;
        noise.active = true;
      }
      break;
    case CMD_STALL:
      stall_request = true;
      break;
    case CMD_CAPTURE:
      if (len >= 1) set_capture_mask(p[0]);
      break;
    case CMD_GPIO: {
      uint8_t g[4];
      put_u32(g, sio_hw->gpio_in);
      while (!out_record('G', g, 4)) {
      }
      break;
    }
    default:
      queue_errors++;
      break;
  }
}

void poll_commands() {
  static uint8_t state = 0, cmd = 0, len = 0, pos = 0, sum = 0;
  static uint8_t buf[64];
  while (Serial.available() > 0) {
    const uint8_t b = (uint8_t)Serial.read();
    switch (state) {
      case 0:
        if (b == 0xA5) state = 1;
        break;
      case 1:
        cmd = b;
        sum = b;
        state = 2;
        break;
      case 2:
        len = b;
        sum = (uint8_t)(sum + b);
        pos = 0;
        state = (len > sizeof buf) ? 0 : (len ? 3 : 4);
        break;
      case 3:
        buf[pos++] = b;
        sum = (uint8_t)(sum + b);
        if (pos == len) state = 4;
        break;
      case 4:
        if (b == sum) {
          handle_command(cmd, buf, len);
        } else {
          queue_errors++;
        }
        state = 0;
        break;
    }
  }
}

void stream_out() {
  if (!streaming) return;
  const uint64_t t_snapshot = time_us_64();  // read the time first, then the head
  const uint32_t head = ring_head;
  uint32_t tail = ring_tail;
  while (tail != head) {
    uint8_t p[125];
    uint8_t n = 0;
    uint32_t t = tail;
    while (t != head && n < 25) {
      put_u32(p + n * 5, ring[t].t);
      p[n * 5 + 4] = ring[t].flags;
      n++;
      t = (t + 1) & (RING - 1);
    }
    if (!out_record('E', p, (uint8_t)(n * 5))) break;
    tail = t;
    ring_tail = tail;
  }
  if (tail == head && t_snapshot - last_time_record >= 5000) {
    uint8_t p[8];
    put_u64(p, t_snapshot);
    if (out_record('T', p, 8)) last_time_record = t_snapshot;
  }
}

}  // namespace

// Runs on core 0, once per main loop pass.
void bench_loop_hook(uint64_t now_us) {
  if (loop_last_us) {
    const uint32_t pass = (uint32_t)(now_us - loop_last_us);
    if (pass > loop_max_us) loop_max_us = pass;
  }
  loop_last_us = now_us;

  // The USB serial is serviced by core 1. When the PC asks for the bootloader
  // (1200 baud touch, used by the upload), the Arduino core parks core 1 in
  // the boot ROM and waits for a watchdog reset. Core 0 feeds the watchdog, so
  // that reset would never come: when core 1 stops, stop feeding.
  const uint32_t hb = core1_heartbeat;
  if (hb != heartbeat_seen || heartbeat_change_us == 0) {
    heartbeat_seen = hb;
    heartbeat_change_us = now_us;
  }
  if (stall_request || (now_us - heartbeat_change_us) > CORE1_DEAD_US) {
    for (;;) {
    }
  }
}

void setup1() {
  boot_reset_by_watchdog = watchdog_enable_caused_reboot();  // timeout, not a commanded reboot

  gpio_init(PIN_BENCH_JUMPER);
  gpio_disable_pulls(PIN_BENCH_JUMPER);
  gpio_set_dir(PIN_BENCH_JUMPER, GPIO_IN);  // jumper open

  for (uint pin : {PIN_BENCH_DRIVE_RX, PIN_BENCH_ESP_RX}) {
    gpio_init(pin);
    gpio_set_dir(pin, GPIO_IN);
    gpio_set_pulls(pin, true, false);
  }

  const uint offset = pio_add_program(pio0, &uart_tx_program);
  pio_uart_tx_init(0, PIN_BENCH_DRIVE_TX, offset, BUS_BAUD);
  pio_uart_tx_init(1, PIN_BENCH_ESP_TX, offset, ESP_BAUD);

  irq_set_exclusive_handler(IO_IRQ_BANK0, edge_isr);
  irq_set_priority(IO_IRQ_BANK0, 0x40);  // edge timestamps come before the queue timer
  set_capture_mask(0x1F);
  irq_set_enabled(IO_IRQ_BANK0, true);

  // Created here, so its interrupt runs on this core.
  alarm_pool_t* pool = alarm_pool_create_with_unused_hardware_alarm(4);
  alarm_pool_add_repeating_timer_us(pool, -1000, queue_timer_cb, nullptr, &queue_timer);

  // Boot burst: poll the firmware right from the start, so the time from
  // reset to its first reply can be read from the capture later (T5). The
  // edges stay in the ring until the PC turns streaming on.
  const uint64_t t0 = time_us_64();
  for (uint8_t i = 0; i < 25; i++) {
    const uint8_t b1 = (uint8_t)((i << 4) | 1);
    uint8_t req[4] = {0x28, b1, 0x20, 0};
    // CRC-8, polynomial 0x07, initial value 0xF3
    uint8_t crc = 0xF3;
    for (uint8_t k = 0; k < 3; k++) {
      crc ^= req[k];
      for (uint8_t j = 0; j < 8; j++) crc = (crc & 0x80) ? (uint8_t)((crc << 1) ^ 7) : (uint8_t)(crc << 1);
    }
    req[3] = crc;
    enqueue(0, 833, t0 + (uint64_t)i * 12000, req, 4);
  }
}

void loop1() {
  core1_heartbeat = core1_heartbeat + 1;
  run_queue();
  run_noise();
  poll_commands();
  stream_out();
  worker_busy = true;  // from here the timer interrupt runs the send queue
  auth_worker_step();
  worker_busy = false;
}

#endif  // BENCH_BRIDGE
