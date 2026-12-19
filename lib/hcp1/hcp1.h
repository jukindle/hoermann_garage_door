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

constexpr size_t BUS_REPLY_MAX = 6;

// ---------------------------------------------------------------------------
// ESP link. Every frame, both directions: 55 cmd len data[len] chk, where chk
// is the 8-bit sum of all bytes before it.
//
//   Pico -> ESP  00  status      lo hi                           (door status word)
//   ESP -> Pico  10  challenge   (no data)                       "give me a challenge"
//   Pico -> ESP  10  challenge   code nonce[16] lifetime_s
//   ESP -> Pico  11  signed      nonce[16] key_slot command sig[64]
//   Pico -> ESP  11  result      code nonce[0..3]
//
// There is no unsigned command frame. Upstream's "55 01 01 action chk" is
// ignored like any other unknown frame.
constexpr uint8_t ESP_SYNC = 0x55;
constexpr uint8_t ESP_CMD_STATUS = 0x00;
constexpr uint8_t ESP_CMD_CHALLENGE = 0x10;
constexpr uint8_t ESP_CMD_SIGNED = 0x11;

constexpr size_t NONCE_LEN = 16;
constexpr size_t SIG_LEN = 64;      // r || s, 32 bytes each, big-endian
constexpr size_t PUBKEY_LEN = 64;   // X || Y, 32 bytes each, big-endian
constexpr size_t RESULT_TAG_LEN = 4;

constexpr size_t ESP_SIGNED_DATA_LEN = NONCE_LEN + 2 + SIG_LEN;  // 82
constexpr size_t ESP_RX_DATA_MAX = ESP_SIGNED_DATA_LEN;
constexpr size_t ESP_STATUS_FRAME_LEN = 6;
constexpr size_t ESP_CHALLENGE_FRAME_LEN = 4 + 2 + NONCE_LEN;    // 22
constexpr size_t ESP_RESULT_FRAME_LEN = 4 + 1 + RESULT_TAG_LEN;  // 9
// The longest frame to the ESP must fit the 32-byte transmit FIFO of the UART.
constexpr size_t ESP_TX_FRAME_MAX = ESP_CHALLENGE_FRAME_LEN;

// Commands a phone can sign. The numbers are the gate's action codes.
constexpr uint8_t SIGNED_CMD_OPEN = 1;
constexpr uint8_t SIGNED_CMD_CLOSE = 2;

// Code byte of the challenge and result frames.
enum class AuthCode : uint8_t {
  Ok = 0,            // challenge issued / command handed to the drive
  BadSignature = 1,  // the signature does not fit key, challenge and command
  NoChallenge = 2,   // none issued, expired, already used, or another nonce
  UnknownKey = 3,    // no public key in that slot
  BadCommand = 4,    // not open or close
  BusDown = 5,       // the drive is silent, nothing can be delivered
  Busy = 6,          // another command is being verified
  NotReady = 7,      // no random number ready yet, or no verdict from core 1
};

// The bytes a phone signs (ECDSA P-256 over their SHA-256):
//   "GARAGENTOR-CMD-1" nonce[16] command key_slot
constexpr char SIGNED_MSG_TAG[] = "GARAGENTOR-CMD-1";
constexpr size_t SIGNED_MSG_TAG_LEN = sizeof(SIGNED_MSG_TAG) - 1;  // 16
constexpr size_t SIGNED_MSG_LEN = SIGNED_MSG_TAG_LEN + NONCE_LEN + 2;  // 34

// CRC-8, polynomial 0x07, initial value 0xF3. A whole frame including its CRC gives 0.
uint8_t crc8(const uint8_t* p, size_t n);

size_t build_scan_reply(uint8_t request_byte1, uint8_t out[5]);
size_t build_status_reply(uint8_t request_byte1, uint16_t word, uint8_t out[6]);
size_t build_esp_status_frame(uint16_t status, uint8_t out[ESP_STATUS_FRAME_LEN]);
size_t build_esp_challenge_frame(AuthCode code, const uint8_t nonce[NONCE_LEN],
                                 uint8_t out[ESP_CHALLENGE_FRAME_LEN]);
size_t build_esp_result_frame(AuthCode code, const uint8_t tag[RESULT_TAG_LEN],
                              uint8_t out[ESP_RESULT_FRAME_LEN]);

// ---------------------------------------------------------------------------
// What the controller needs from the cryptography. On the chip this is core 1
// (src/auth_worker.cpp); nothing here may block.
struct VerifyJob {
  uint8_t nonce[NONCE_LEN];
  uint8_t key_slot;
  uint8_t command;
  uint8_t sig[SIG_LEN];
};

enum class Verdict : uint8_t { Pending, Valid, Invalid, NoKey };

class CryptoPort {
 public:
  // A fresh random nonce. False when none is ready.
  virtual bool take_nonce(uint8_t out[NONCE_LEN]) = 0;
  // Hands a job to the verifier. False while it is still busy.
  virtual bool start_verify(const VerifyJob& job) = 0;
  // Verdict on the job handed over last.
  virtual Verdict poll_verify() = 0;

 protected:
  ~CryptoPort() = default;
};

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
  uint8_t data[ESP_RX_DATA_MAX];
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
  // Without a crypto port every challenge request is answered "not ready".
  explicit Controller(CryptoPort* crypto = nullptr) : crypto_(crypto) {}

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
  // Next answer to a challenge request or a signed command (0 = none). Call
  // only when it can be sent, and after poll_status_frame: status goes first.
  size_t poll_auth_frame(uint8_t out[ESP_TX_FRAME_MAX]);

  // --- housekeeping, call every main loop pass
  void tick(bool cmd_en_raw, uint64_t now_us);

  bool bus_alive(uint64_t now_us) const {
    return seen_broadcast_ && elapsed_us(now_us, last_broadcast_us_) < BUS_ALIVE_TIMEOUT_US;
  }
  uint16_t status() const { return status_; }
  bool cmd_enabled() const { return cmd_en_.state(); }
  bool command_pending() const { return gate_.pending(); }
  bool challenge_live() const { return auth_ == AuthState::Issued; }
  bool verifying() const { return auth_ == AuthState::Verifying; }

 private:
  enum class AuthState : uint8_t { Idle, Issued, Verifying };

  void on_challenge_request(uint64_t now_us);
  void on_signed_command(const EspFrame& f, uint64_t now_us);
  void queue_result(AuthCode code, const uint8_t tag[RESULT_TAG_LEN]);
  void auth_reset();

  BusMatcher matcher_;
  EspDecoder esp_;
  CommandGate gate_;
  Debouncer cmd_en_;

  // Signed commands. One challenge at a time, one use each.
  CryptoPort* crypto_;
  AuthState auth_ = AuthState::Idle;
  uint8_t nonce_[NONCE_LEN] = {};  // Issued: the live challenge. Verifying: the one in work
  uint64_t issued_us_ = 0;
  uint8_t verify_command_ = 0;
  uint64_t verify_start_us_ = 0;
  // Answers waiting for the transmitter, one slot per kind (the newer wins).
  bool tx_challenge_pending_ = false;
  bool tx_result_pending_ = false;
  uint8_t tx_challenge_[ESP_CHALLENGE_FRAME_LEN] = {};
  uint8_t tx_result_[ESP_RESULT_FRAME_LEN] = {};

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
