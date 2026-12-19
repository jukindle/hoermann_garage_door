#include "garagentor_pico.h"

#include <cstdio>
#include <cstring>

#include "esphome/core/hal.h"
#include "esphome/core/log.h"

namespace esphome {
namespace garagentor_pico {

static const char *const TAG = "garagentor_pico";

static int hex_nibble(char c) {
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;
  return -1;
}

// Exactly 2 * len hex digits, nothing else.
static bool parse_hex_exact(const std::string &s, uint8_t *out, size_t len) {
  if (s.size() != 2 * len)
    return false;
  for (size_t i = 0; i < len; i++) {
    const int hi = hex_nibble(s[2 * i]);
    const int lo = hex_nibble(s[2 * i + 1]);
    if (hi < 0 || lo < 0)
      return false;
    out[i] = (uint8_t) ((hi << 4) | lo);
  }
  return true;
}

void GaragentorPico::setup() {
#ifdef USE_BINARY_SENSOR
  if (this->link_sensor_ != nullptr)
    this->link_sensor_->publish_state(false);
#endif
}

void GaragentorPico::dump_config() {
  ESP_LOGCONFIG(TAG, "Garagentor bus MCU link:");
  ESP_LOGCONFIG(TAG, "  Link timeout: %u ms", (unsigned) this->link_timeout_ms_);
  ESP_LOGCONFIG(TAG, "  Commands: open/close, only with a phone's signature (checked by the Pico)");
}

void GaragentorPico::loop() {
  const uint32_t now = millis();

  uint8_t b;
  while (this->available() > 0 && this->read_byte(&b)) {
    if (this->rx_pos_ != 0 && now - this->rx_last_ms_ > RX_GAP_MS)
      this->rx_pos_ = 0;
    this->rx_last_ms_ = now;
    if (this->rx_pos_ == 0) {
      if (b == SYNC)
        this->rx_buf_[this->rx_pos_++] = b;
      continue;
    }
    this->rx_buf_[this->rx_pos_++] = b;
    if (this->rx_pos_ == 3 && b > RX_DATA_MAX) {
      this->rx_pos_ = 0;
      continue;
    }
    if (this->rx_pos_ < 3)
      continue;
    const size_t len = this->rx_buf_[2];
    if (this->rx_pos_ < 3 + len + 1)
      continue;
    uint8_t sum = 0;
    for (size_t i = 0; i < 3 + len; i++)
      sum = (uint8_t) (sum + this->rx_buf_[i]);
    this->rx_pos_ = 0;
    if (sum == b)
      this->handle_frame_(this->rx_buf_[1], &this->rx_buf_[3], len);
  }

  // Signed difference: last_status_ms_ is taken inside handle_status_() and can
  // be a millisecond later than `now`, which was read at the top of loop().
  if (this->link_ok_ && (int32_t) (now - this->last_status_ms_) > (int32_t) this->link_timeout_ms_)
    this->set_link_(false);

  if (this->challenge_pending_ && (int32_t) (now - this->challenge_deadline_ms_) >= 0) {
    ESP_LOGW(TAG, "No answer to the challenge request (Pico silent, jumper open or GPIO wire missing?)");
    this->challenge_error_ = "timeout";
    this->challenge_pending_ = false;
  }
  if (this->tx_active_ && (int32_t) (now - this->tx_deadline_ms_) >= 0) {
    ESP_LOGW(TAG, "No answer to the signed command");
    this->finish_command_(this->tx_call_id_, "timeout");
  }
}

void GaragentorPico::send_frame_(uint8_t cmd, const uint8_t *data, size_t len) {
  uint8_t frame[3 + NONCE_LEN + 2 + SIG_LEN + 1];
  if (len > sizeof(frame) - 4)
    return;
  frame[0] = SYNC;
  frame[1] = cmd;
  frame[2] = (uint8_t) len;
  if (len)
    memcpy(&frame[3], data, len);
  uint8_t sum = 0;
  for (size_t i = 0; i < 3 + len; i++)
    sum = (uint8_t) (sum + frame[i]);
  frame[3 + len] = sum;
  this->write_array(frame, 3 + len + 1);
}

void GaragentorPico::handle_frame_(uint8_t cmd, const uint8_t *data, size_t len) {
  if (cmd == CMD_STATUS && len == 2) {
    this->handle_status_((uint16_t) (data[0] | (data[1] << 8)));
  } else if (cmd == CMD_CHALLENGE && len == 2 + NONCE_LEN) {
    if (!this->challenge_pending_)
      return;
    this->challenge_pending_ = false;
    if (data[0] == 0) {
      memcpy(this->challenge_, &data[1], NONCE_LEN);
      this->challenge_lifetime_s_ = data[1 + NONCE_LEN];
      this->challenge_error_ = nullptr;
    } else {
      this->challenge_error_ = code_string_(data[0]);
    }
  } else if (cmd == CMD_SIGNED && len == 5) {
    if (!this->tx_active_ || memcmp(&data[1], this->tx_tag_, sizeof(this->tx_tag_)) != 0)
      return;
    this->finish_command_(this->tx_call_id_, code_string_(data[0]));
  }
}

// Same order of the checks and the same words as the upstream uapbridge
// component, so Home Assistant sees the states it always saw.
void GaragentorPico::handle_status_(uint16_t word) {
  this->last_status_ms_ = millis();
  const bool first = !this->have_status_;
  const uint16_t old = this->status_word_;
  this->have_status_ = true;
  this->status_word_ = word;

  const uint8_t lo = (uint8_t) word;
  const char *state = "Stopped";
  if (lo & 0x01) {
    state = "Open";
  } else if (lo & 0x02) {
    state = "Closed";
  } else if ((lo & 0x60) == 0x40) {
    state = "Opening";
  } else if ((lo & 0x60) == 0x60) {
    state = "Closing";
  } else if (lo & 0x80) {
    state = "Venting";
  } else if (lo & 0x10) {
    state = "Error";
  }
  if (first || this->status_string_ != state) {
    this->status_string_ = state;
#ifdef USE_TEXT_SENSOR
    if (this->status_text_ != nullptr)
      this->status_text_->publish_state(this->status_string_);
#endif
  }
#ifdef USE_BINARY_SENSOR
  const uint16_t changed = first ? 0xFFFF : (uint16_t) (old ^ word);
  if (this->relay_sensor_ != nullptr && (changed & 0x0004))
    this->relay_sensor_->publish_state((word & 0x0004) != 0);
  if (this->error_sensor_ != nullptr && (changed & 0x0010))
    this->error_sensor_->publish_state((word & 0x0010) != 0);
  if (this->prewarn_sensor_ != nullptr && (changed & 0x0100))
    this->prewarn_sensor_->publish_state((word & 0x0100) != 0);
#else
  (void) old;
#endif
  if (!this->link_ok_)
    this->set_link_(true);
}

void GaragentorPico::set_link_(bool ok) {
  this->link_ok_ = ok;
  ESP_LOGI(TAG, "Status frames from the Pico: %s", ok ? "arriving" : "stopped");
#ifdef USE_BINARY_SENSOR
  if (this->link_sensor_ != nullptr)
    this->link_sensor_->publish_state(ok);
#endif
}

// ---------------------------------------------------------------- challenge
void GaragentorPico::request_challenge() {
  if (this->challenge_pending_)
    return;
  this->challenge_pending_ = true;
  this->challenge_deadline_ms_ = millis() + CHALLENGE_TIMEOUT_MS;
  this->send_frame_(CMD_CHALLENGE, nullptr, 0);
}

std::string GaragentorPico::challenge_hex() const {
  static const char digits[] = "0123456789abcdef";
  std::string s;
  if (this->challenge_error_ != nullptr)
    return s;
  s.reserve(2 * NONCE_LEN);
  for (uint8_t b : this->challenge_) {
    s.push_back(digits[b >> 4]);
    s.push_back(digits[b & 15]);
  }
  return s;
}

// ------------------------------------------------------------ signed command
void GaragentorPico::submit_command(uint32_t call_id, const std::string &challenge_hex, int key_slot,
                                    const std::string &command, const std::string &signature_hex) {
  uint8_t data[NONCE_LEN + 2 + SIG_LEN];
  uint8_t cmd = 0;
  if (command == "open") {
    cmd = 1;
  } else if (command == "close") {
    cmd = 2;
  }
  if (cmd == 0 || key_slot < 0 || key_slot > 255 || !parse_hex_exact(challenge_hex, &data[0], NONCE_LEN) ||
      !parse_hex_exact(signature_hex, &data[NONCE_LEN + 2], SIG_LEN)) {
    ESP_LOGW(TAG, "Signed command refused here: malformed request");
    this->finish_command_(call_id, "invalid_request");
    return;
  }
  if (this->tx_active_) {
    this->finish_command_(call_id, "busy");
    return;
  }
  data[NONCE_LEN] = (uint8_t) key_slot;
  data[NONCE_LEN + 1] = cmd;
  this->tx_active_ = true;
  this->tx_call_id_ = call_id;
  this->tx_deadline_ms_ = millis() + COMMAND_TIMEOUT_MS;
  memcpy(this->tx_tag_, data, sizeof(this->tx_tag_));
  this->tx_command_ = cmd;
  this->tx_key_slot_ = (uint8_t) key_slot;
  this->send_frame_(CMD_SIGNED, data, sizeof(data));
}

void GaragentorPico::finish_command_(uint32_t call_id, const char *result) {
  this->finished_[this->finished_pos_] = {call_id, result};
  this->finished_pos_ = (this->finished_pos_ + 1) % (sizeof(this->finished_) / sizeof(this->finished_[0]));
  if (!this->tx_active_ || this->tx_call_id_ != call_id)
    return;  // refused before it was sent
  this->tx_active_ = false;
  char text[48];
  snprintf(text, sizeof(text), "%s, key %u: %s", this->tx_command_ == 1 ? "open" : "close",
           (unsigned) this->tx_key_slot_, result);
  ESP_LOGI(TAG, "Signed command: %s", text);
#ifdef USE_TEXT_SENSOR
  if (this->last_command_text_ != nullptr)
    this->last_command_text_->publish_state(text);
#endif
}

const char *GaragentorPico::command_result(uint32_t call_id) const {
  const size_t n = sizeof(this->finished_) / sizeof(this->finished_[0]);
  for (size_t i = 1; i <= n; i++) {  // newest first
    const Finished &f = this->finished_[(this->finished_pos_ + n - i) % n];
    if (f.result != nullptr && f.call_id == call_id)
      return f.result;
  }
  return "timeout";
}

const char *GaragentorPico::code_string_(uint8_t code) {
  switch (code) {
    case 0:
      return "ok";
    case 1:
      return "bad_signature";
    case 2:
      return "no_challenge";
    case 3:
      return "unknown_key";
    case 4:
      return "bad_command";
    case 5:
      return "bus_down";
    case 6:
      return "busy";
    case 7:
      return "not_ready";
    default:
      return "unknown_code";
  }
}

}  // namespace garagentor_pico
}  // namespace esphome
