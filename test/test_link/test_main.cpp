// End-to-end host test: phone -> ESPHome component -> Pico controller -> drive.
//
// The real source of the ESPHome component (esphome/components/garagentor_pico)
// is compiled here against a few stub headers and wired, byte by byte, to the
// real hcp1::Controller with a real signature check. This is the test that
// both sides of the UART agree on the frames. Run with: pio test -e native
#include <unity.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "authcrypto.h"
#include "hcp1.h"
#include "uECC.h"

#include "../../esphome/components/garagentor_pico/garagentor_pico.cpp"

namespace esphome {
uint32_t stub_millis = 0;
}

using namespace hcp1;
using esphome::garagentor_pico::GaragentorPico;

void setUp() {}
void tearDown() {}

// ----------------------------------------------------------------- the phone
struct Phone {
  uint8_t priv[32];
  uint8_t pub[PUBKEY_LEN];
  Phone() { TEST_ASSERT_EQUAL(1, uECC_make_key(pub, priv, uECC_secp256r1())); }
};

static std::string to_hex(const uint8_t* p, size_t n) {
  static const char d[] = "0123456789abcdef";
  std::string s;
  for (size_t i = 0; i < n; i++) {
    s.push_back(d[p[i] >> 4]);
    s.push_back(d[p[i] & 15]);
  }
  return s;
}
static std::vector<uint8_t> from_hex(const std::string& s) {
  std::vector<uint8_t> v;
  for (size_t i = 0; i + 1 < s.size(); i += 2) v.push_back((uint8_t)std::stoi(s.substr(i, 2), nullptr, 16));
  return v;
}
// Signs what the app signs: tag, challenge, command, key slot. Hex in, hex out.
static std::string phone_sign(const Phone& p, const std::string& challenge_hex, const char* command, int key_slot) {
  const std::vector<uint8_t> nonce = from_hex(challenge_hex);
  uint8_t msg[SIGNED_MSG_LEN], hash[32], sig[SIG_LEN];
  authcrypto::build_signed_message(nonce.data(), strcmp(command, "open") == 0 ? 1 : 2, (uint8_t)key_slot, msg);
  authcrypto::sha256(msg, sizeof msg, hash);
  TEST_ASSERT_EQUAL(1, uECC_sign(p.priv, hash, sizeof hash, sig, uECC_secp256r1()));
  return to_hex(sig, SIG_LEN);
}

// ---------------------------------------------------------- core 1 stand-in
struct Crypto final : CryptoPort {
  const Phone* phones[2] = {nullptr, nullptr};
  uint64_t now = 0, done_at = 0;
  uint32_t counter = 0;
  bool active = false;
  Verdict verdict = Verdict::Pending;
  bool take_nonce(uint8_t out[NONCE_LEN]) override {
    counter++;
    uint8_t seed[4];
    memcpy(seed, &counter, 4);
    uint8_t d[32];
    authcrypto::sha256(seed, 4, d);
    memcpy(out, d, NONCE_LEN);
    return true;
  }
  bool start_verify(const VerifyJob& job) override {
    if (active && now < done_at) return false;
    active = true;
    done_at = now + 300000;
    verdict = job.key_slot >= 2 || !phones[job.key_slot]
                  ? Verdict::NoKey
                  : authcrypto::verify_command(phones[job.key_slot]->pub, job) ? Verdict::Valid : Verdict::Invalid;
    return true;
  }
  Verdict poll_verify() override { return (!active || now < done_at) ? Verdict::Pending : verdict; }
};

// ------------------------------------------------- both boards and the drive
static uint8_t crc_of(const std::vector<uint8_t>& b) { return crc8(b.data(), b.size()); }

struct World {
  Phone julien, partner;
  Crypto crypto;
  Controller pico{&crypto};
  GaragentorPico esp;
  esphome::text_sensor::TextSensor status, last_command;
  esphome::binary_sensor::BinarySensor link, relay, error, prewarn;
  uint64_t now = 5000000;
  bool jumper = true;
  bool drive_on = true;
  uint16_t door = 0x0002;
  uint8_t counter = 0;
  uint64_t next_poll = 0;
  std::vector<uint16_t> words;  // response word of every status reply the drive got
  uint32_t next_call_id = 100;

  World() {
    crypto.phones[0] = &julien;
    crypto.phones[1] = &partner;
    esp.set_status_text_sensor(&status);
    esp.set_last_command_text_sensor(&last_command);
    esp.set_link_binary_sensor(&link);
    esp.set_relay_binary_sensor(&relay);
    esp.set_error_binary_sensor(&error);
    esp.set_prewarn_binary_sensor(&prewarn);
    esp.setup();
    run(200);
  }
  void bus(std::vector<uint8_t> f) {
    f.push_back(crc_of(f));
    for (uint8_t b : f) pico.on_bus_byte(b, now);
    if (pico.reply_pending()) {
      uint8_t out[BUS_REPLY_MAX];
      const size_t n = pico.build_reply(pico.reply_due_us(), out);
      if (n == 6) words.push_back((uint16_t)(out[3] | (out[4] << 8)));
      pico.on_tx_done();
    }
  }
  // One millisecond of everything.
  void step() {
    now += 1000;
    crypto.now = now;
    esphome::stub_millis = (uint32_t)(now / 1000);
    if (drive_on && now >= next_poll) {  // the drive polls every 100 ms
      next_poll = now + 100000;
      counter = (uint8_t)((counter + 1) & 15);
      bus({0x00, (uint8_t)((counter << 4) | 2), (uint8_t)door, (uint8_t)(door >> 8)});
      bus({0x28, (uint8_t)((counter << 4) | 1), 0x20});
    }
    pico.tick(jumper, now);
    // ESP -> Pico: two bytes per millisecond, like 19200 baud
    for (int i = 0; i < 2 && !esp.stub_tx.empty(); i++) {
      pico.on_esp_byte(esp.stub_tx.front(), now);
      esp.stub_tx.pop_front();
    }
    // Pico -> ESP
    uint8_t f[ESP_TX_FRAME_MAX];
    const size_t n = pico.poll_status_frame(now, f) ? ESP_STATUS_FRAME_LEN : pico.poll_auth_frame(f);
    esp.stub_rx.insert(esp.stub_rx.end(), f, f + n);
    esp.loop();
  }
  void run(unsigned ms) {
    for (unsigned i = 0; i < ms; i++) step();
  }

  // What the two API actions in garagentor.yaml do.
  struct Challenge {
    bool ok;
    std::string challenge, error;
    int lifetime_s;
  };
  Challenge get_challenge() {
    esp.request_challenge();
    for (int i = 0; i < 3000 && esp.challenge_pending(); i++) step();
    if (esp.challenge_pending()) return {false, "", "timeout", 0};
    if (!esp.challenge_ok()) return {false, "", esp.challenge_error(), 0};
    return {true, esp.challenge_hex(), "", esp.challenge_lifetime_s()};
  }
  std::string signed_command(const std::string& challenge, int key_slot, const std::string& command,
                             const std::string& signature) {
    const uint32_t id = next_call_id++;
    esp.submit_command(id, challenge, key_slot, command, signature);
    for (int i = 0; i < 8000 && esp.command_pending(id); i++) step();
    return esp.command_result(id);
  }
  // The whole thing as the app does it.
  std::string phone_command(const Phone& p, int key_slot, const char* command) {
    const Challenge c = get_challenge();
    if (!c.ok) return "challenge:" + c.error;
    return signed_command(c.challenge, key_slot, command, phone_sign(p, c.challenge, command, key_slot));
  }
  unsigned count_word(uint16_t w) const {
    unsigned n = 0;
    for (uint16_t x : words) n += x == w;
    return n;
  }
};

// ---------------------------------------------------------------------- tests
static void test_status_reaches_the_sensors() {
  World w;
  TEST_ASSERT_TRUE(w.link.state);
  TEST_ASSERT_TRUE(w.esp.link_ok());
  TEST_ASSERT_EQUAL_STRING("Closed", w.status.state.c_str());
  const struct {
    uint16_t word;
    const char* text;
  } v[] = {{0x0040, "Opening"}, {0x0001, "Open"}, {0x0060, "Closing"}, {0x0002, "Closed"},
           {0x0000, "Stopped"}, {0x0080, "Venting"}, {0x0010, "Error"}, {0x0202, "Closed"}};
  for (auto& t : v) {
    w.door = t.word;
    w.run(300);
    TEST_ASSERT_EQUAL_STRING(t.text, w.status.state.c_str());
    TEST_ASSERT_EQUAL_HEX16(t.word, w.esp.status_word());
  }
  w.door = 0x0116;  // closed, option relay, error, pre-warning
  w.run(300);
  TEST_ASSERT_TRUE(w.relay.state && w.error.state && w.prewarn.state);
  w.door = 0x0002;
  w.run(300);
  TEST_ASSERT_FALSE(w.relay.state || w.error.state || w.prewarn.state);
  // the drive goes silent: the Pico stops sending after 3 s, the link sensor follows
  w.drive_on = false;
  w.run(12000);
  TEST_ASSERT_TRUE(w.link.state);
  w.run(2000);
  TEST_ASSERT_FALSE(w.link.state);
  TEST_ASSERT_EQUAL_STRING("Closed", w.status.state.c_str());  // text keeps the last state
  w.drive_on = true;
  w.run(300);
  TEST_ASSERT_TRUE(w.link.state);
}

static void test_both_phones_open_and_close() {
  World w;
  TEST_ASSERT_EQUAL_STRING("ok", w.phone_command(w.julien, 0, "open").c_str());
  w.run(300);
  TEST_ASSERT_EQUAL_UINT32(1, w.count_word(WORD_OPEN));
  TEST_ASSERT_EQUAL_STRING("open, key 0: ok", w.last_command.state.c_str());
  TEST_ASSERT_EQUAL_STRING("ok", w.phone_command(w.partner, 1, "close").c_str());
  w.run(300);
  TEST_ASSERT_EQUAL_UINT32(1, w.count_word(WORD_CLOSE));
  TEST_ASSERT_EQUAL_UINT32(1, w.count_word(WORD_OPEN));
  TEST_ASSERT_EQUAL_STRING("close, key 1: ok", w.last_command.state.c_str());
  // every other reply to the drive said "nothing to do"
  TEST_ASSERT_EQUAL_UINT32(w.words.size() - 2, w.count_word(WORD_NONE));
  // the challenge is 32 hex digits and announces its lifetime
  const World::Challenge c = w.get_challenge();
  TEST_ASSERT_TRUE(c.ok);
  TEST_ASSERT_EQUAL_UINT32(32, c.challenge.size());
  TEST_ASSERT_EQUAL(30, c.lifetime_s);
}

static void test_everything_else_is_refused() {
  World w;
  World::Challenge c = w.get_challenge();
  // signed by the wrong phone
  TEST_ASSERT_EQUAL_STRING(
      "bad_signature", w.signed_command(c.challenge, 0, "open", phone_sign(w.partner, c.challenge, "open", 0)).c_str());
  // the right signature after that: the challenge is used up
  TEST_ASSERT_EQUAL_STRING(
      "no_challenge", w.signed_command(c.challenge, 0, "open", phone_sign(w.julien, c.challenge, "open", 0)).c_str());
  // signed "close", sent as "open"
  c = w.get_challenge();
  TEST_ASSERT_EQUAL_STRING(
      "bad_signature", w.signed_command(c.challenge, 0, "open", phone_sign(w.julien, c.challenge, "close", 0)).c_str());
  // a good command, then the same request again (replay)
  c = w.get_challenge();
  const std::string sig = phone_sign(w.julien, c.challenge, "close", 0);
  TEST_ASSERT_EQUAL_STRING("ok", w.signed_command(c.challenge, 0, "close", sig).c_str());
  TEST_ASSERT_EQUAL_STRING("no_challenge", w.signed_command(c.challenge, 0, "close", sig).c_str());
  w.run(300);
  TEST_ASSERT_EQUAL_UINT32(1, w.count_word(WORD_CLOSE));
  // a slot without a key
  c = w.get_challenge();
  TEST_ASSERT_EQUAL_STRING(
      "unknown_key", w.signed_command(c.challenge, 5, "open", phone_sign(w.julien, c.challenge, "open", 5)).c_str());
  // requests the ESP does not even pass on
  c = w.get_challenge();
  const std::string good = phone_sign(w.julien, c.challenge, "open", 0);
  TEST_ASSERT_EQUAL_STRING("invalid_request", w.signed_command(c.challenge, 0, "stop", good).c_str());
  TEST_ASSERT_EQUAL_STRING("invalid_request", w.signed_command(c.challenge, 0, "OPEN", good).c_str());
  TEST_ASSERT_EQUAL_STRING("invalid_request", w.signed_command(c.challenge, -1, "open", good).c_str());
  TEST_ASSERT_EQUAL_STRING("invalid_request", w.signed_command(c.challenge, 256, "open", good).c_str());
  TEST_ASSERT_EQUAL_STRING("invalid_request", w.signed_command(c.challenge.substr(2), 0, "open", good).c_str());
  TEST_ASSERT_EQUAL_STRING("invalid_request", w.signed_command(c.challenge, 0, "open", good + "00").c_str());
  TEST_ASSERT_EQUAL_STRING("invalid_request", w.signed_command(c.challenge, 0, "open", "zz" + good.substr(2)).c_str());
  TEST_ASSERT_EQUAL_STRING("invalid_request", w.signed_command("", 0, "open", "").c_str());
  // ... and which therefore left the challenge alone
  TEST_ASSERT_EQUAL_STRING("ok", w.signed_command(c.challenge, 0, "open", good).c_str());
  w.run(300);
  TEST_ASSERT_EQUAL_UINT32(1, w.count_word(WORD_OPEN));
  TEST_ASSERT_EQUAL_UINT32(1, w.count_word(WORD_CLOSE));
  TEST_ASSERT_EQUAL_UINT32(w.words.size() - 2, w.count_word(WORD_NONE));
}

static void test_two_calls_at_the_same_time() {
  World w;
  const World::Challenge c = w.get_challenge();
  const std::string sig = phone_sign(w.julien, c.challenge, "open", 0);
  w.esp.submit_command(1, c.challenge, 0, "open", sig);
  w.esp.submit_command(2, c.challenge, 0, "open", sig);  // while the first is under way
  TEST_ASSERT_TRUE(w.esp.command_pending(1));
  TEST_ASSERT_FALSE(w.esp.command_pending(2));
  TEST_ASSERT_EQUAL_STRING("busy", w.esp.command_result(2));
  for (int i = 0; i < 8000 && w.esp.command_pending(1); i++) w.step();
  TEST_ASSERT_EQUAL_STRING("ok", w.esp.command_result(1));
  TEST_ASSERT_EQUAL_STRING("busy", w.esp.command_result(2));
  w.run(300);
  TEST_ASSERT_EQUAL_UINT32(1, w.count_word(WORD_OPEN));
  // two phones ask for a challenge at the same moment: both get the live one
  w.esp.request_challenge();
  w.esp.request_challenge();
  for (int i = 0; i < 3000 && w.esp.challenge_pending(); i++) w.step();
  TEST_ASSERT_TRUE(w.esp.challenge_ok());
  const std::string ch = w.esp.challenge_hex();
  TEST_ASSERT_EQUAL_STRING("ok", w.signed_command(ch, 1, "close", phone_sign(w.partner, ch, "close", 1)).c_str());
  TEST_ASSERT_EQUAL_STRING("no_challenge", w.signed_command(ch, 0, "close", phone_sign(w.julien, ch, "close", 0)).c_str());
}

static void test_jumper_open_or_drive_silent() {
  World w;
  w.jumper = false;  // the Pico's command jumper is not fitted
  w.run(200);
  TEST_ASSERT_EQUAL_STRING("challenge:timeout", w.phone_command(w.julien, 0, "open").c_str());
  TEST_ASSERT_EQUAL_STRING("timeout",
                           w.signed_command(std::string(32, 'a'), 0, "open", std::string(128, 'b')).c_str());
  TEST_ASSERT_EQUAL_STRING("Closed", w.status.state.c_str());  // status still works
  TEST_ASSERT_TRUE(w.link.state);
  w.jumper = true;
  w.run(200);
  TEST_ASSERT_EQUAL_STRING("ok", w.phone_command(w.julien, 0, "open").c_str());
  w.run(300);  // the drive fetches the command with its next poll

  w.drive_on = false;  // drive unplugged
  w.run(4000);
  TEST_ASSERT_EQUAL_STRING("bus_down", w.phone_command(w.julien, 0, "open").c_str());
  w.drive_on = true;
  w.run(300);
  TEST_ASSERT_EQUAL_STRING("ok", w.phone_command(w.partner, 1, "close").c_str());
  w.run(300);
  TEST_ASSERT_EQUAL_UINT32(1, w.count_word(WORD_OPEN));
  TEST_ASSERT_EQUAL_UINT32(1, w.count_word(WORD_CLOSE));
}

// Garbage from Home Assistant and garbage on the wire never move the door.
static void test_garbage_in_both_directions() {
  World w;
  uint32_t x = 12345;
  auto rnd = [&x]() {
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    return x;
  };
  static const char hexd[] = "0123456789abcdef";
  for (int i = 0; i < 300; i++) {
    std::string ch, sig;
    for (int k = 0; k < 32; k++) ch.push_back(hexd[rnd() & 15]);
    for (int k = 0; k < 128; k++) sig.push_back(hexd[rnd() & 15]);
    if (i % 3 == 0) ch = w.get_challenge().challenge;  // the live challenge, a random signature
    const std::string r = w.signed_command(ch, (int)(rnd() % 3), (rnd() & 1) ? "open" : "close", sig);
    TEST_ASSERT_TRUE(r == "no_challenge" || r == "bad_signature" || r == "unknown_key");
  }
  for (int i = 0; i < 200000; i++) {  // random bytes straight into the Pico's receiver
    w.pico.on_esp_byte((uint8_t)rnd(), w.now);
    if ((i & 7) == 0) w.step();
  }
  w.esp.stub_rx.clear();
  for (int i = 0; i < 200000; i++) {  // and into the ESP's
    w.esp.stub_rx.push_back((uint8_t)rnd());
    if ((i & 7) == 0) w.step();
  }
  w.run(2000);
  TEST_ASSERT_EQUAL_UINT32(w.words.size(), w.count_word(WORD_NONE));
  TEST_ASSERT_EQUAL_STRING("ok", w.phone_command(w.julien, 0, "open").c_str());  // still alive
}

// Found on the door on 2026-12-19: the link sensor went off and on with every
// status frame, because the time of the frame was read after the time used
// for the timeout check, and the unsigned difference wrapped around.
void test_link_sensor_does_not_flap() {
  World w;
  w.run(1500);
  TEST_ASSERT_TRUE(w.link.state);
  for (int i = 0; i < 30000; i++) {
    w.step();
    TEST_ASSERT_TRUE_MESSAGE(w.link.state, "link sensor dropped while status frames arrive");
  }
}

int main(int, char**) {
  UNITY_BEGIN();
  RUN_TEST(test_status_reaches_the_sensors);
  RUN_TEST(test_link_sensor_does_not_flap);
  RUN_TEST(test_both_phones_open_and_close);
  RUN_TEST(test_everything_else_is_refused);
  RUN_TEST(test_two_calls_at_the_same_time);
  RUN_TEST(test_jumper_open_or_drive_silent);
  RUN_TEST(test_garbage_in_both_directions);
  return UNITY_END();
}
