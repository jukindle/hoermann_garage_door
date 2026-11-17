// Hörmann HCP1 / UAP1 protocol logic. No hardware headers, no globals, no heap.
// Time is passed in as 64-bit microseconds (never wraps, R7).
#pragma once
#include <stddef.h>
#include <stdint.h>

#include "config.h"

namespace hcp1 {

// Time since "then". A "then" that is newer than "now" counts as zero: the
// receive interrupt stamps bytes after the main loop took its "now".
static inline uint64_t elapsed_us(uint64_t now_us, uint64_t then_us) {
  return now_us > then_us ? now_us - then_us : 0;
}

constexpr uint8_t ADDR_BROADCAST = 0x00;
constexpr uint8_t ADDR_UAP1 = 0x28;
constexpr uint8_t ADDR_MASTER = 0x80;
constexpr uint8_t UAP1_TYPE = 0x14;
constexpr uint8_t CMD_BUS_SCAN = 0x01;
constexpr uint8_t CMD_STATUS_REQUEST = 0x20;
constexpr uint8_t CMD_STATUS_RESPONSE = 0x29;

constexpr uint16_t WORD_NONE = 0x1000;
constexpr uint16_t WORD_OPEN = 0x1001;
constexpr uint16_t WORD_CLOSE = 0x1002;
constexpr uint16_t WORD_IMPULSE = 0x1004;
constexpr uint16_t WORD_LIGHT = 0x1008;
constexpr uint16_t WORD_VENTING = 0x1010;
constexpr uint16_t WORD_SOFT_STOP = 0x10FF;
constexpr uint16_t WORD_EMERGENCY_STOP = 0x0000;

constexpr uint16_t STATUS_MOVING_MASK = 0x0060;
constexpr uint16_t STATUS_OPENING = 0x0040;
constexpr uint16_t STATUS_CLOSING = 0x0060;

constexpr uint8_t ESP_SYNC = 0x55;
constexpr uint8_t ESP_CMD_STATUS = 0x00;
constexpr uint8_t ESP_CMD_ACTION = 0x01;
constexpr size_t ESP_STATUS_FRAME_LEN = 6;
constexpr size_t BUS_REPLY_MAX = 6;

// CRC-8, polynomial 0x07, initial value 0xF3. A whole frame including its CRC gives 0.
uint8_t crc8(const uint8_t* p, size_t n);

size_t build_scan_reply(uint8_t request_byte1, uint8_t out[5]);
size_t build_status_reply(uint8_t request_byte1, uint16_t word, uint8_t out[6]);
size_t build_esp_status_frame(uint16_t status, uint8_t out[ESP_STATUS_FRAME_LEN]);

// ---------------------------------------------------------------------------
// Bus frame matcher: sliding window over the last 5 bytes plus CRC.
enum class BusEvent : uint8_t { None, Broadcast, BusScan, StatusRequest };

class BusMatcher {
 public:
  BusEvent push(uint8_t b);
  void reset() { fill_ = 0; }
  uint16_t status() const { return status_; }          // valid after Broadcast
  uint8_t request_byte1() const { return req_byte1_; }  // valid after a request

 private:
  uint8_t w_[5] = {0, 0, 0, 0, 0};
  uint8_t fill_ = 0;
  uint8_t req_byte1_ = 0;
  uint16_t status_ = 0;
};

// ---------------------------------------------------------------------------
// ESP link frame decoder: 55 cmd len data[len] chk.
struct EspFrame {
  uint8_t cmd;
  uint8_t len;
  uint8_t data[15];
};

class EspDecoder {
 public:
  // True when a complete frame with a valid checksum ended with this byte.
  bool push(uint8_t b, uint64_t now_us, EspFrame& out);
  void reset() { pos_ = 0; }

 private:
  uint8_t pos_ = 0;  // 0 = waiting for sync
  uint8_t sum_ = 0;
  uint64_t last_us_ = 0;
  EspFrame f_ = {};
};

// ---------------------------------------------------------------------------
// Command gate: holds the response word for the next status reply.
class CommandGate {
 public:
  // The only function that can store a word other than WORD_NONE (S2).
  bool submit(uint8_t action, bool cmd_enabled, bool bus_alive, uint16_t door_status,
              uint64_t now_us);
  // Word for the reply that is about to be sent; the gate is empty afterwards.
  uint16_t take(bool cmd_enabled, uint64_t now_us);
  // Drops the word when it expired or the jumper is open.
  void service(bool cmd_enabled, uint64_t now_us);
  bool pending() const { return pending_; }

 private:
  void clear() {
    word_ = WORD_NONE;
    pending_ = false;
  }
  uint16_t word_ = WORD_NONE;
  bool pending_ = false;
  uint64_t set_us_ = 0;
};

// ---------------------------------------------------------------------------
// Debounce for the CMD_EN jumper. Starts as "open".
class Debouncer {
 public:
  bool update(bool raw, uint64_t now_us);
  bool state() const { return state_; }

 private:
  bool state_ = false;
  bool candidate_ = false;
  uint64_t since_us_ = 0;
};

// ---------------------------------------------------------------------------
// Everything the firmware does, minus the hardware. main.cpp only moves bytes
// and time in and out of this class, so the host tests exercise the same code.
class Controller {
 public:
  // --- bus side
  BusEvent on_bus_byte(uint8_t b, uint64_t rx_time_us);
  bool reply_pending() const { return reply_ != BusEvent::None; }
  uint64_t reply_due_us() const { return reply_due_us_; }
  // Builds the pending reply (0 = nothing to send). A command word is consumed here.
  size_t build_reply(uint64_t now_us, uint8_t out[BUS_REPLY_MAX]);
  // After a transmission: forget everything received meanwhile (R5).
  void on_tx_done() { matcher_.reset(); }

  // --- ESP side
  void on_esp_byte(uint8_t b, uint64_t now_us);
  void on_esp_error() { esp_.reset(); }
  // True when a status frame must be sent now. Call only when it can be sent.
  bool poll_status_frame(uint64_t now_us, uint8_t out[ESP_STATUS_FRAME_LEN]);

  // --- housekeeping, call every main loop pass
  void tick(bool cmd_en_raw, uint64_t now_us);

  bool bus_alive(uint64_t now_us) const {
    return seen_broadcast_ && elapsed_us(now_us, last_broadcast_us_) < BUS_ALIVE_TIMEOUT_US;
  }
  uint16_t status() const { return status_; }
  bool cmd_enabled() const { return cmd_en_.state(); }
  bool command_pending() const { return gate_.pending(); }

 private:
  BusMatcher matcher_;
  EspDecoder esp_;
  CommandGate gate_;
  Debouncer cmd_en_;

  BusEvent reply_ = BusEvent::None;
  uint8_t reply_byte1_ = 0;
  uint64_t reply_due_us_ = 0;

  bool seen_broadcast_ = false;
  uint64_t last_broadcast_us_ = 0;
  uint16_t status_ = 0;

  bool status_sent_ = false;
  uint16_t status_sent_value_ = 0;
  uint64_t status_sent_us_ = 0;
};

}  // namespace hcp1
