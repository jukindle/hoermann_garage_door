#pragma once

#include <string>

#include "esphome/components/uart/uart.h"
#include "esphome/core/component.h"
#include "esphome/core/defines.h"

#ifdef USE_BINARY_SENSOR
#include "esphome/components/binary_sensor/binary_sensor.h"
#endif
#ifdef USE_TEXT_SENSOR
#include "esphome/components/text_sensor/text_sensor.h"
#endif

namespace esphome {
namespace garagentor_pico {

// Link to the Garagentor bus MCU (Raspberry Pi Pico), 19200 8N1.
//
// Every frame, both directions: 55 cmd len data[len] chk (chk = 8-bit sum).
//   Pico -> ESP  00  lo hi                                 door status word
//   ESP -> Pico  10  (no data)                             challenge request
//   Pico -> ESP  10  code nonce[16] lifetime_s             challenge
//   ESP -> Pico  11  nonce[16] key_slot command sig[64]    signed command
//   Pico -> ESP  11  code nonce[0..3]                      result
//
// The ESP only carries the challenge and the signature between the phone and
// the Pico. It holds no key and cannot produce a command the Pico accepts.
class GaragentorPico : public Component, public uart::UARTDevice {
 public:
  void setup() override;
  void loop() override;
  void dump_config() override;

  void set_link_timeout(uint32_t ms) { this->link_timeout_ms_ = ms; }
#ifdef USE_TEXT_SENSOR
  void set_status_text_sensor(text_sensor::TextSensor *s) { this->status_text_ = s; }
  void set_last_command_text_sensor(text_sensor::TextSensor *s) { this->last_command_text_ = s; }
#endif
#ifdef USE_BINARY_SENSOR
  void set_link_binary_sensor(binary_sensor::BinarySensor *s) { this->link_sensor_ = s; }
  void set_relay_binary_sensor(binary_sensor::BinarySensor *s) { this->relay_sensor_ = s; }
  void set_error_binary_sensor(binary_sensor::BinarySensor *s) { this->error_sensor_ = s; }
  void set_prewarn_binary_sensor(binary_sensor::BinarySensor *s) { this->prewarn_sensor_ = s; }
#endif

  bool link_ok() const { return this->link_ok_; }
  uint16_t status_word() const { return this->status_word_; }
  const std::string &status_string() const { return this->status_string_; }

  // ---- for the "get_challenge" action
  // Asks the Pico for a challenge (joins a request that is already under way).
  void request_challenge();
  bool challenge_pending() const { return this->challenge_pending_; }
  // After challenge_pending() turned false:
  bool challenge_ok() const { return this->challenge_error_ == nullptr; }
  const char *challenge_error() const { return this->challenge_error_ ? this->challenge_error_ : ""; }
  std::string challenge_hex() const;
  int challenge_lifetime_s() const { return this->challenge_lifetime_s_; }

  // ---- for the "signed_command" action. call_id tells parallel calls apart.
  void submit_command(uint32_t call_id, const std::string &challenge_hex, int key_slot, const std::string &command,
                      const std::string &signature_hex);
  bool command_pending(uint32_t call_id) const { return this->tx_active_ && this->tx_call_id_ == call_id; }
  // ok, bad_signature, no_challenge, unknown_key, bad_command, bus_down, busy,
  // not_ready, timeout, invalid_request
  const char *command_result(uint32_t call_id) const;

 protected:
  static constexpr uint8_t SYNC = 0x55;
  static constexpr uint8_t CMD_STATUS = 0x00;
  static constexpr uint8_t CMD_CHALLENGE = 0x10;
  static constexpr uint8_t CMD_SIGNED = 0x11;
  static constexpr size_t NONCE_LEN = 16;
  static constexpr size_t SIG_LEN = 64;
  static constexpr size_t RX_DATA_MAX = 32;
  static constexpr uint32_t RX_GAP_MS = 100;
  static constexpr uint32_t CHALLENGE_TIMEOUT_MS = 1500;
  // The Pico gives up on its verifier after 3 s and says so; this is the backstop.
  static constexpr uint32_t COMMAND_TIMEOUT_MS = 5000;

  void send_frame_(uint8_t cmd, const uint8_t *data, size_t len);
  void handle_frame_(uint8_t cmd, const uint8_t *data, size_t len);
  void handle_status_(uint16_t word);
  void set_link_(bool ok);
  void finish_command_(uint32_t call_id, const char *result);
  static const char *code_string_(uint8_t code);

  uint32_t link_timeout_ms_{10000};

  // receiver
  uint8_t rx_buf_[3 + RX_DATA_MAX + 1];
  size_t rx_pos_{0};
  uint32_t rx_last_ms_{0};

  // door status
  bool link_ok_{false};
  bool have_status_{false};
  uint32_t last_status_ms_{0};
  uint16_t status_word_{0};
  std::string status_string_{"unknown"};

  // challenge
  bool challenge_pending_{false};
  uint32_t challenge_deadline_ms_{0};
  const char *challenge_error_{"none"};
  uint8_t challenge_[NONCE_LEN]{};
  int challenge_lifetime_s_{0};

  // signed command under way, and the results of the last few
  bool tx_active_{false};
  uint32_t tx_call_id_{0};
  uint32_t tx_deadline_ms_{0};
  uint8_t tx_tag_[4]{};
  uint8_t tx_command_{0};
  uint8_t tx_key_slot_{0};
  struct Finished {
    uint32_t call_id;
    const char *result;
  };
  Finished finished_[4]{};
  size_t finished_pos_{0};

#ifdef USE_TEXT_SENSOR
  text_sensor::TextSensor *status_text_{nullptr};
  text_sensor::TextSensor *last_command_text_{nullptr};
#endif
#ifdef USE_BINARY_SENSOR
  binary_sensor::BinarySensor *link_sensor_{nullptr};
  binary_sensor::BinarySensor *relay_sensor_{nullptr};
  binary_sensor::BinarySensor *error_sensor_{nullptr};
  binary_sensor::BinarySensor *prewarn_sensor_{nullptr};
#endif
};

}  // namespace garagentor_pico
}  // namespace esphome
