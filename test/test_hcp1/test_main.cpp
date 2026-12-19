// Tier 1: host tests for lib/hcp1. Run with: pio test -e native
#include <unity.h>

#include <cstdio>
#include <cstring>
#include <memory>
#include <random>
#include <vector>

#include "authcrypto.h"
#include "hcp1.h"
#include "uECC.h"

using namespace hcp1;

void setUp() {}
void tearDown() {}

// ---------------------------------------------------------------------------
// Independent CRC oracle: the lookup table copied from upstream pic16/hoermann.c.
static const uint8_t crctable[256] = {
    0x00, 0x07, 0x0E, 0x09, 0x1C, 0x1B, 0x12, 0x15, 0x38, 0x3F, 0x36, 0x31, 0x24, 0x23, 0x2A, 0x2D, 0x70, 0x77, 0x7E,
    0x79, 0x6C, 0x6B, 0x62, 0x65, 0x48, 0x4F, 0x46, 0x41, 0x54, 0x53, 0x5A, 0x5D, 0xE0, 0xE7, 0xEE, 0xE9, 0xFC, 0xFB,
    0xF2, 0xF5, 0xD8, 0xDF, 0xD6, 0xD1, 0xC4, 0xC3, 0xCA, 0xCD, 0x90, 0x97, 0x9E, 0x99, 0x8C, 0x8B, 0x82, 0x85, 0xA8,
    0xAF, 0xA6, 0xA1, 0xB4, 0xB3, 0xBA, 0xBD, 0xC7, 0xC0, 0xC9, 0xCE, 0xDB, 0xDC, 0xD5, 0xD2, 0xFF, 0xF8, 0xF1, 0xF6,
    0xE3, 0xE4, 0xED, 0xEA, 0xB7, 0xB0, 0xB9, 0xBE, 0xAB, 0xAC, 0xA5, 0xA2, 0x8F, 0x88, 0x81, 0x86, 0x93, 0x94, 0x9D,
    0x9A, 0x27, 0x20, 0x29, 0x2E, 0x3B, 0x3C, 0x35, 0x32, 0x1F, 0x18, 0x11, 0x16, 0x03, 0x04, 0x0D, 0x0A, 0x57, 0x50,
    0x59, 0x5E, 0x4B, 0x4C, 0x45, 0x42, 0x6F, 0x68, 0x61, 0x66, 0x73, 0x74, 0x7D, 0x7A, 0x89, 0x8E, 0x87, 0x80, 0x95,
    0x92, 0x9B, 0x9C, 0xB1, 0xB6, 0xBF, 0xB8, 0xAD, 0xAA, 0xA3, 0xA4, 0xF9, 0xFE, 0xF7, 0xF0, 0xE5, 0xE2, 0xEB, 0xEC,
    0xC1, 0xC6, 0xCF, 0xC8, 0xDD, 0xDA, 0xD3, 0xD4, 0x69, 0x6E, 0x67, 0x60, 0x75, 0x72, 0x7B, 0x7C, 0x51, 0x56, 0x5F,
    0x58, 0x4D, 0x4A, 0x43, 0x44, 0x19, 0x1E, 0x17, 0x10, 0x05, 0x02, 0x0B, 0x0C, 0x21, 0x26, 0x2F, 0x28, 0x3D, 0x3A,
    0x33, 0x34, 0x4E, 0x49, 0x40, 0x47, 0x52, 0x55, 0x5C, 0x5B, 0x76, 0x71, 0x78, 0x7F, 0x6A, 0x6D, 0x64, 0x63, 0x3E,
    0x39, 0x30, 0x37, 0x22, 0x25, 0x2C, 0x2B, 0x06, 0x01, 0x08, 0x0F, 0x1A, 0x1D, 0x14, 0x13, 0xAE, 0xA9, 0xA0, 0xA7,
    0xB2, 0xB5, 0xBC, 0xBB, 0x96, 0x91, 0x98, 0x9F, 0x8A, 0x8D, 0x84, 0x83, 0xDE, 0xD9, 0xD0, 0xD7, 0xC2, 0xC5, 0xCC,
    0xCB, 0xE6, 0xE1, 0xE8, 0xEF, 0xFA, 0xFD, 0xF4, 0xF3};

static uint8_t oracle_crc(const uint8_t* p, size_t n) {
  uint8_t crc = 0xF3;
  for (size_t i = 0; i < n; i++) crc = crctable[p[i] ^ crc];
  return crc;
}

// ---------------------------------------------------------------------------
// Two phones for the tests: key pairs made once per run with micro-ecc.
typedef std::vector<uint8_t> Bytes;

struct TestKeys {
  uint8_t priv[2][32];
  uint8_t pub[2][PUBKEY_LEN];
  TestKeys() {
    for (int i = 0; i < 2; i++) TEST_ASSERT_EQUAL(1, uECC_make_key(pub[i], priv[i], uECC_secp256r1()));
  }
};
static const TestKeys& keys() {
  static TestKeys k;
  return k;
}

// What a phone does: sign "tag nonce command key_slot" with its private key.
// "signer" is the phone that signs, "key_slot" the slot it claims.
static Bytes sign_command(int signer, const Bytes& nonce, uint8_t command, uint8_t key_slot) {
  uint8_t msg[SIGNED_MSG_LEN], hash[authcrypto::SHA256_LEN], sig[SIG_LEN];
  authcrypto::build_signed_message(nonce.data(), command, key_slot, msg);
  authcrypto::sha256(msg, sizeof msg, hash);
  TEST_ASSERT_EQUAL(1, uECC_sign(keys().priv[signer], hash, sizeof hash, sig, uECC_secp256r1()));
  return Bytes(sig, sig + SIG_LEN);
}

static Bytes esp_frame(uint8_t cmd, const Bytes& data) {
  Bytes f = {0x55, cmd, (uint8_t)data.size()};
  f.insert(f.end(), data.begin(), data.end());
  uint8_t sum = 0;
  for (uint8_t x : f) sum = (uint8_t)(sum + x);
  f.push_back(sum);
  return f;
}
static Bytes challenge_request() { return esp_frame(ESP_CMD_CHALLENGE, {}); }
static Bytes signed_frame(const Bytes& nonce, uint8_t key_slot, uint8_t command, const Bytes& sig) {
  Bytes d = nonce;
  d.push_back(key_slot);
  d.push_back(command);
  d.insert(d.end(), sig.begin(), sig.end());
  return esp_frame(ESP_CMD_SIGNED, d);
}

// Stands in for core 1: nonces from a counter, real signature checks against
// the two test keys, verdict available "verify_us" after the job was handed over.
struct FakeCrypto final : CryptoPort {
  uint64_t now = 0;
  uint64_t verify_us = 300000;
  bool nonce_ready = true;
  bool stuck = false;        // never delivers a verdict
  bool always_valid = false; // for the fuzz tests: the worst possible verifier
  uint32_t counter = 0;
  unsigned nonces_taken = 0, jobs = 0;
  bool job_active = false;
  bool job_stuck = false;
  uint64_t done_at = 0;
  Verdict verdict = Verdict::Pending;

  bool finished() const { return !job_active || (!job_stuck && now >= done_at); }

  bool take_nonce(uint8_t out[NONCE_LEN]) override {
    if (!nonce_ready) return false;
    counter++;
    for (size_t i = 0; i < NONCE_LEN; i++) out[i] = (uint8_t)(0xA0 + i + counter * 17);
    memcpy(out, &counter, sizeof counter);
    nonces_taken++;
    return true;
  }
  bool start_verify(const VerifyJob& job) override {
    if (!finished()) return false;
    jobs++;
    job_active = true;
    job_stuck = stuck;
    done_at = now + verify_us;
    if (always_valid) {
      verdict = Verdict::Valid;
    } else if (job.key_slot >= 2) {
      verdict = Verdict::NoKey;
    } else {
      verdict = authcrypto::verify_command(keys().pub[job.key_slot], job) ? Verdict::Valid
                                                                          : Verdict::Invalid;
    }
    return true;
  }
  Verdict poll_verify() override {
    if (!job_active || !finished()) return Verdict::Pending;
    return verdict;
  }
};

// ---------------------------------------------------------------------------
// Small harness around Controller: feeds bytes, collects replies like main.cpp.
struct Rig {
  std::shared_ptr<FakeCrypto> crypto = std::make_shared<FakeCrypto>();
  Controller c{crypto.get()};
  uint64_t now = 1000000;
  bool jumper = false;
  std::vector<Bytes> replies;
  std::vector<Bytes> status_frames;
  std::vector<Bytes> auth_frames;  // challenge and result frames to the ESP

  void advance(uint64_t us) {
    // tick in 1 ms steps like a fast main loop
    const uint64_t end = now + us;
    while (now < end) {
      now += (end - now > 1000) ? 1000 : (end - now);
      service();
    }
  }
  void service() {
    crypto->now = now;
    c.tick(jumper, now);
    uint8_t f[ESP_TX_FRAME_MAX];
    if (c.poll_status_frame(now, f)) {
      status_frames.push_back(Bytes(f, f + ESP_STATUS_FRAME_LEN));
    } else if (size_t n = c.poll_auth_frame(f)) {
      auth_frames.push_back(Bytes(f, f + n));
    }
  }
  void set_jumper(bool closed) {
    jumper = closed;
    advance(60000);
  }
  // Bytes from the drive, 521 us apart. A request is answered after the delay.
  void bus(const Bytes& b) {
    for (uint8_t x : b) {
      now += 521;
      c.on_bus_byte(x, now);
      service();
    }
    if (c.reply_pending()) {
      now = c.reply_due_us();
      uint8_t out[BUS_REPLY_MAX];
      size_t n = c.build_reply(now, out);
      if (n) replies.push_back(Bytes(out, out + n));
      now += 4100;
      c.on_tx_done();
      service();
    }
  }
  void esp(const Bytes& b) {
    for (uint8_t x : b) {
      now += 521;
      crypto->now = now;
      c.on_esp_byte(x, now);
      service();
    }
  }
  Bytes last_reply() { return replies.empty() ? Bytes() : replies.back(); }

  // --- the phone's side of a signed command
  // Asks for a challenge. Returns the code byte; the nonce goes to "nonce".
  int challenge(Bytes* nonce = nullptr) {
    const size_t before = auth_frames.size();
    esp(challenge_request());
    advance(2000);
    if (auth_frames.size() != before + 1) return -1;
    const Bytes& f = auth_frames.back();
    if (f.size() != ESP_CHALLENGE_FRAME_LEN || f[1] != ESP_CMD_CHALLENGE) return -2;
    if (nonce) *nonce = Bytes(f.begin() + 4, f.begin() + 4 + NONCE_LEN);
    return f[3];
  }
  // Sends a signed frame and waits for the result frame (-1 = none within 5 s).
  // The bus is kept alive meanwhile unless "keep_bus" is false.
  int send_signed(const Bytes& frame, bool keep_bus = true) {
    const size_t before = auth_frames.size();
    esp(frame);
    for (int i = 0; i < 50 && auth_frames.size() == before; i++) {
      advance(100000 - 5 * 521);
      if (keep_bus) bus(broadcast_frame);
    }
    if (auth_frames.size() == before) return -1;
    const Bytes& f = auth_frames.back();
    if (f.size() != ESP_RESULT_FRAME_LEN || f[1] != ESP_CMD_SIGNED) return -2;
    return f[3];
  }
  // The whole exchange for an honest phone.
  int command(uint8_t cmd, int phone = 0) {
    Bytes nonce;
    const int code = challenge(&nonce);
    if (code != 0) return 100 + code;
    return send_signed(signed_frame(nonce, (uint8_t)phone, cmd, sign_command(phone, nonce, cmd, (uint8_t)phone)));
  }
  Bytes broadcast_frame;  // what the drive keeps repeating, set by live_rig()
};

static Bytes with_crc(Bytes b) {
  b.push_back(oracle_crc(b.data(), b.size()));
  return b;
}
static Bytes broadcast(uint8_t counter, uint16_t status) {
  return with_crc({0x00, (uint8_t)((counter << 4) | 2), (uint8_t)status, (uint8_t)(status >> 8)});
}
static Bytes status_request(uint8_t counter) {
  return with_crc({0x28, (uint8_t)((counter << 4) | 1), 0x20});
}
static Bytes bus_scan(uint8_t counter) {
  return with_crc({0x28, (uint8_t)((counter << 4) | 2), 0x01, 0x80});
}
// Upstream's unsigned command frame. This firmware must ignore it.
static Bytes legacy_cmd(uint8_t action) {
  return {0x55, 0x01, 0x01, action, (uint8_t)(0x55 + 0x01 + 0x01 + action)};
}
static uint16_t reply_word(const Bytes& r) { return (uint16_t)(r[3] | (r[4] << 8)); }

#define ASSERT_BYTES(expected, actual)                                         \
  do {                                                                         \
    Bytes e_ = expected, a_ = actual;                                          \
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(e_.size(), a_.size(), "length");          \
    TEST_ASSERT_EQUAL_HEX8_ARRAY(e_.data(), a_.data(), e_.size());             \
  } while (0)

// A rig with a live bus (door closed) and the jumper closed.
static Rig live_rig(uint16_t status = 0x0002) {
  Rig r;
  r.set_jumper(true);
  r.broadcast_frame = broadcast(1, status);
  r.bus(r.broadcast_frame);
  return r;
}

// ------------------------------------------------------------------ CRC tests
static void test_crc_matches_upstream_examples() {
  const uint8_t a[] = {0x00, 0x92, 0x12, 0x02, 0x35};
  const uint8_t b[] = {0x28, 0xA1, 0x20, 0x2E};
  TEST_ASSERT_EQUAL_HEX8(0x35, crc8(a, 4));
  TEST_ASSERT_EQUAL_HEX8(0x00, crc8(a, 5));
  TEST_ASSERT_EQUAL_HEX8(0x2E, crc8(b, 3));
  TEST_ASSERT_EQUAL_HEX8(0x00, crc8(b, 4));
}

static void test_crc_matches_upstream_table() {
  std::mt19937 rng(1);
  for (int i = 0; i < 20000; i++) {
    uint8_t buf[18];
    size_t n = rng() % 19;
    for (size_t k = 0; k < n; k++) buf[k] = (uint8_t)rng();
    TEST_ASSERT_EQUAL_HEX8(oracle_crc(buf, n), crc8(buf, n));
  }
}

// -------------------------------------------------- section 5 bus test vectors
static void test_bus_vectors_broadcast() {
  struct {
    Bytes frame;
    uint16_t status;
  } v[] = {
      {{0x00, 0x92, 0x12, 0x02, 0x35}, 0x0212},
      {{0x00, 0x12, 0x02, 0x00, 0x67}, 0x0002},
      {{0x00, 0x32, 0x40, 0x00, 0x55}, 0x0040},
      {{0x00, 0x42, 0x60, 0x00, 0x9C}, 0x0060},
  };
  for (auto& t : v) {
    Rig r;
    r.bus(t.frame);
    TEST_ASSERT_EQUAL_HEX16(t.status, r.c.status());
    TEST_ASSERT_TRUE(r.c.bus_alive(r.now));
    TEST_ASSERT_EQUAL_UINT32(0, r.replies.size());
  }
}

static void test_bus_vectors_scan() {
  Rig r;
  r.bus({0x28, 0x32, 0x01, 0x80, 0xEC});
  ASSERT_BYTES(Bytes({0x80, 0x42, 0x14, 0x28, 0x83}), r.last_reply());
  r.bus({0x28, 0xF2, 0x01, 0x80, 0x61});  // counter wraps F -> 0
  ASSERT_BYTES(Bytes({0x80, 0x02, 0x14, 0x28, 0x05}), r.last_reply());
  TEST_ASSERT_EQUAL_UINT32(2, r.replies.size());
}

static void test_bus_vectors_status_request() {
  struct {
    uint16_t word;
    Bytes reply;
  } v[] = {
      {WORD_NONE, {0x80, 0xB3, 0x29, 0x00, 0x10, 0x93}},
      {WORD_OPEN, {0x80, 0xB3, 0x29, 0x01, 0x10, 0x86}},
      {WORD_CLOSE, {0x80, 0xB3, 0x29, 0x02, 0x10, 0xB9}},
      {WORD_IMPULSE, {0x80, 0xB3, 0x29, 0x04, 0x10, 0xC7}},
      {WORD_LIGHT, {0x80, 0xB3, 0x29, 0x08, 0x10, 0x3B}},
      {WORD_VENTING, {0x80, 0xB3, 0x29, 0x10, 0x10, 0xC4}},
      {WORD_SOFT_STOP, {0x80, 0xB3, 0x29, 0xFF, 0x10, 0x44}},
      {WORD_EMERGENCY_STOP, {0x80, 0xB3, 0x29, 0x00, 0x00, 0xE3}},
  };
  for (auto& t : v) {
    uint8_t out[6];
    TEST_ASSERT_EQUAL_UINT32(6, build_status_reply(0xA1, t.word, out));
    ASSERT_BYTES(t.reply, Bytes(out, out + 6));
  }
  // Through the controller: nothing pending, then a signed open, a signed close.
  const Bytes none = {0x80, 0xB3, 0x29, 0x00, 0x10, 0x93};
  Rig r = live_rig(0x0002);
  r.bus({0x28, 0xA1, 0x20, 0x2E});
  ASSERT_BYTES(none, r.last_reply());
  TEST_ASSERT_EQUAL(0, r.command(SIGNED_CMD_OPEN));
  r.bus({0x28, 0xA1, 0x20, 0x2E});
  ASSERT_BYTES(v[1].reply, r.last_reply());
  r.bus({0x28, 0xA1, 0x20, 0x2E});  // delivered once
  ASSERT_BYTES(none, r.last_reply());
  TEST_ASSERT_EQUAL(0, r.command(SIGNED_CMD_CLOSE, 1));
  r.bus({0x28, 0xA1, 0x20, 0x2E});
  ASSERT_BYTES(v[2].reply, r.last_reply());
  r.bus({0x28, 0xA1, 0x20, 0x2E});
  ASSERT_BYTES(none, r.last_reply());
}

static void test_bus_rejects_bad_frames() {
  Rig r;
  r.bus({0x28, 0xA1, 0x20, 0x2F});             // corrupt CRC
  r.bus(with_crc({0x29, 0xA1, 0x20}));         // other address
  r.bus(with_crc({0x29, 0x32, 0x01, 0x80}));   // scan for another address
  r.bus({0x28, 0xA1, 0x20});                   // truncated
  r.bus({0x28, 0x32, 0x01, 0x80});             // truncated scan
  r.bus(with_crc({0x28, 0xA1, 0x21}));         // unknown command
  r.bus(with_crc({0x28, 0x32, 0x01, 0x81}));   // scan from another master
  r.bus(with_crc({0x80, 0xB3, 0x29, 0x00, 0x10}));  // a reply (echo)
  TEST_ASSERT_EQUAL_UINT32(0, r.replies.size());
  TEST_ASSERT_FALSE(r.c.bus_alive(r.now));
}

static void test_bus_leading_break_byte() {
  for (int with_break = 0; with_break < 2; with_break++) {
    Rig r;
    Bytes pre = with_break ? Bytes({0x00}) : Bytes();
    auto join = [&](Bytes f) {
      Bytes b = pre;
      b.insert(b.end(), f.begin(), f.end());
      return b;
    };
    r.bus(join({0x00, 0x92, 0x12, 0x02, 0x35}));
    TEST_ASSERT_EQUAL_HEX16(0x0212, r.c.status());
    r.bus(join({0x28, 0xA1, 0x20, 0x2E}));
    ASSERT_BYTES(Bytes({0x80, 0xB3, 0x29, 0x00, 0x10, 0x93}), r.last_reply());
    r.bus(join({0x28, 0x32, 0x01, 0x80, 0xEC}));
    ASSERT_BYTES(Bytes({0x80, 0x42, 0x14, 0x28, 0x83}), r.last_reply());
    TEST_ASSERT_EQUAL_UINT32(2, r.replies.size());
  }
}

// Broadcast, status request, our own reply echoed back, next broadcast.
static void test_bus_realistic_stream_with_echo() {
  Rig r;
  size_t expected = 0;
  for (int i = 0; i < 64; i++) {
    uint8_t c = (uint8_t)(i & 0x0F);
    r.bus({0x00});  // break
    r.bus(broadcast(c, 0x0002));
    r.bus({0x00});
    r.bus(status_request(c));
    expected++;
    TEST_ASSERT_EQUAL_UINT32(expected, r.replies.size());
    Bytes rep = r.last_reply();
    Bytes want = with_crc({0x80, (uint8_t)((((c + 1) & 0x0F) << 4) | 3), 0x29, 0x00, 0x10});
    ASSERT_BYTES(want, rep);
    // the transceiver echoes break + reply into our receiver after the fact
    r.bus({0x00});
    r.bus(rep);
    TEST_ASSERT_EQUAL_UINT32(expected, r.replies.size());
  }
}

static void test_counter_wrap_all_values() {
  Rig r;
  for (int c = 0; c < 16; c++) {
    r.bus(status_request((uint8_t)c));
    TEST_ASSERT_EQUAL_HEX8((((c + 1) & 0x0F) << 4) | 3, r.last_reply()[1]);
    r.bus(bus_scan((uint8_t)c));
    TEST_ASSERT_EQUAL_HEX8((((c + 1) & 0x0F) << 4) | 2, r.last_reply()[1]);
    TEST_ASSERT_EQUAL_HEX8(0, oracle_crc(r.last_reply().data(), 5));
  }
  TEST_ASSERT_EQUAL_UINT32(32, r.replies.size());
}

static void test_reply_timing_and_late_drop() {
  Controller c;
  uint64_t t = 5000000;
  for (uint8_t b : status_request(3)) c.on_bus_byte(b, t += 521);
  TEST_ASSERT_TRUE(c.reply_pending());
  TEST_ASSERT_EQUAL_UINT64(t + REPLY_DELAY_US, c.reply_due_us());
  uint8_t out[BUS_REPLY_MAX];
  // far too late: nothing is sent, and nothing stays pending
  TEST_ASSERT_EQUAL_UINT32(0, c.build_reply(t + REPLY_DELAY_US + REPLY_MAX_LATE_US + 1, out));
  TEST_ASSERT_FALSE(c.reply_pending());
  for (uint8_t b : status_request(3)) c.on_bus_byte(b, t += 521);
  TEST_ASSERT_EQUAL_UINT32(6, c.build_reply(c.reply_due_us(), out));
  TEST_ASSERT_EQUAL_UINT32(0, c.build_reply(c.reply_due_us(), out));  // only once
}

static void test_bus_alive_window() {
  Rig r;
  TEST_ASSERT_FALSE(r.c.bus_alive(r.now));
  r.bus(broadcast(0, 0x0002));
  r.advance(2900000);
  TEST_ASSERT_TRUE(r.c.bus_alive(r.now));
  r.advance(200000);
  TEST_ASSERT_FALSE(r.c.bus_alive(r.now));
  // requests alone do not make the bus alive, but are still answered (F1)
  r.bus(status_request(1));
  TEST_ASSERT_FALSE(r.c.bus_alive(r.now));
  TEST_ASSERT_EQUAL_UINT32(1, r.replies.size());
}

// Found on the real door: the receive interrupt stamps a broadcast a few
// microseconds after the main loop read its "now". That must not look like
// "no broadcast for ages".
static void test_time_slightly_in_the_past() {
  Controller c;
  uint64_t t = 7000000;
  for (uint8_t b : broadcast(0, 0x0202)) c.on_bus_byte(b, t += 521);
  TEST_ASSERT_TRUE(c.bus_alive(t - 30));
  uint8_t f[ESP_STATUS_FRAME_LEN];
  TEST_ASSERT_TRUE(c.poll_status_frame(t - 30, f));
  TEST_ASSERT_FALSE(c.poll_status_frame(t - 40, f));   // no resend
  TEST_ASSERT_FALSE(c.poll_status_frame(t + 10, f));
  TEST_ASSERT_EQUAL_UINT64(0, elapsed_us(5, 9));
  TEST_ASSERT_EQUAL_UINT64(4, elapsed_us(9, 5));
  // a command handed to the gate in such a pass is accepted and does not expire
  CommandGate g;
  TEST_ASSERT_TRUE(g.submit(1, true, c.bus_alive(t - 25), c.status(), t - 25));
  g.service(true, t - 50);
  TEST_ASSERT_TRUE(g.pending());
  // and a challenge issued "in the future" has not expired
  FakeCrypto fc;
  Controller c2(&fc);
  c2.tick(true, t);
  c2.tick(true, t + 60000);
  for (uint8_t b : challenge_request()) c2.on_esp_byte(b, t + 70000);
  c2.tick(true, t + 60000);
  TEST_ASSERT_TRUE(c2.challenge_live());
}

// ------------------------------------------------------- section 6 ESP vectors
static void test_esp_status_vectors() {
  uint8_t f[ESP_STATUS_FRAME_LEN];
  build_esp_status_frame(0x0212, f);
  const uint8_t a[] = {0x55, 0x00, 0x02, 0x12, 0x02, 0x6B};
  TEST_ASSERT_EQUAL_HEX8_ARRAY(a, f, 6);
  build_esp_status_frame(0x0002, f);
  const uint8_t b[] = {0x55, 0x00, 0x02, 0x02, 0x00, 0x59};
  TEST_ASSERT_EQUAL_HEX8_ARRAY(b, f, 6);
}

// Upstream's ESPHome component sends "55 01 01 action chk" to move the door.
// This firmware has no unsigned command: all 256 of them do nothing, whatever
// the door is doing and with the jumper closed.
static void test_legacy_unsigned_commands_are_ignored() {
  const uint8_t chk[8] = {0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E};
  for (uint8_t a = 0; a < 8; a++) ASSERT_BYTES(Bytes({0x55, 0x01, 0x01, a, chk[a]}), legacy_cmd(a));
  for (uint16_t status : {0x0002, 0x0001, 0x0040, 0x0060}) {
    Rig r = live_rig(status);
    for (int a = 0; a < 256; a++) {
      r.esp(legacy_cmd((uint8_t)a));
      TEST_ASSERT_FALSE(r.c.command_pending());
    }
    r.bus(status_request(2));
    TEST_ASSERT_EQUAL_HEX16(WORD_NONE, reply_word(r.last_reply()));
    TEST_ASSERT_EQUAL_UINT32(0, r.auth_frames.size());
    TEST_ASSERT_EQUAL_UINT32(0, r.crypto->jobs);
  }
}

// ---------------------------------------------------------------- command gate
static void test_gate_every_action_code() {
  for (int a = 0; a < 256; a++) {
    CommandGate g;
    const bool ok = g.submit((uint8_t)a, true, true, 0x0002, 1000);  // closed, not moving
    uint16_t want = WORD_NONE;
    switch (a) {
      case 0: want = 0x0000; break;
      case 1: want = 0x1001; break;
      case 2: want = 0x1002; break;
      case 3: want = 0x1010; break;
      case 4: want = 0x1008; break;
      case 5: want = 0x1004; break;
      default: break;  // 6, 7 ignored while not moving; 8+ unknown
    }
    TEST_ASSERT_EQUAL(a <= 5, ok);
    TEST_ASSERT_EQUAL(ok, g.pending());
    TEST_ASSERT_EQUAL_HEX16(want, g.take(true, 2000));
    TEST_ASSERT_FALSE(g.pending());
  }
}

static void test_gate_soft_stop_condition() {
  const uint16_t not_moving[] = {0x0000, 0x0001, 0x0002, 0x0020, 0x0080, 0x0010, 0x010A};
  for (uint16_t s : not_moving) {
    for (uint8_t a = 6; a <= 7; a++) {
      CommandGate g;
      TEST_ASSERT_FALSE(g.submit(a, true, true, s, 1000));
      TEST_ASSERT_EQUAL_HEX16(WORD_NONE, g.take(true, 2000));
    }
  }
  const uint16_t moving[] = {0x0040, 0x0060, 0x0148, 0x0068};
  for (uint16_t s : moving) {
    CommandGate g;
    TEST_ASSERT_TRUE(g.submit(6, true, true, s, 1000));
    TEST_ASSERT_EQUAL_HEX16(WORD_IMPULSE, g.take(true, 2000));
    TEST_ASSERT_TRUE(g.submit(7, true, true, s, 3000));
    TEST_ASSERT_EQUAL_HEX16(WORD_SOFT_STOP, g.take(true, 4000));
  }
}

static void test_gate_delivered_once_and_newer_replaces_older() {
  Rig r = live_rig();
  TEST_ASSERT_EQUAL(0, r.command(SIGNED_CMD_OPEN));
  TEST_ASSERT_EQUAL(0, r.command(SIGNED_CMD_CLOSE));  // replaces "open"
  r.bus(status_request(0));
  TEST_ASSERT_EQUAL_HEX16(WORD_CLOSE, reply_word(r.last_reply()));
  r.bus(status_request(1));
  TEST_ASSERT_EQUAL_HEX16(WORD_NONE, reply_word(r.last_reply()));
  // a refused command does not wipe a pending one
  TEST_ASSERT_EQUAL(0, r.command(SIGNED_CMD_OPEN));
  TEST_ASSERT_EQUAL((int)AuthCode::BadCommand, r.command(5));
  r.esp(legacy_cmd(2));
  r.bus(status_request(2));
  TEST_ASSERT_EQUAL_HEX16(WORD_OPEN, reply_word(r.last_reply()));
  // a bus scan does not consume the command
  TEST_ASSERT_EQUAL(0, r.command(SIGNED_CMD_OPEN));
  r.bus(bus_scan(3));
  r.bus(status_request(4));
  TEST_ASSERT_EQUAL_HEX16(WORD_OPEN, reply_word(r.last_reply()));
}

static void test_gate_expiry() {
  {
    CommandGate g;
    TEST_ASSERT_TRUE(g.submit(1, true, true, 0x0002, 1000));
    g.service(true, 1000 + 1900000);  // 1.9 s without a status request
    TEST_ASSERT_TRUE(g.pending());
    TEST_ASSERT_EQUAL_HEX16(WORD_OPEN, g.take(true, 1000 + 1900000));
  }
  {
    CommandGate g;
    TEST_ASSERT_TRUE(g.submit(1, true, true, 0x0002, 1000));
    g.service(true, 1000 + 2100000);  // 2.1 s
    TEST_ASSERT_FALSE(g.pending());
    TEST_ASSERT_EQUAL_HEX16(WORD_NONE, g.take(true, 1000 + 2100000));
  }
  {  // expiry is also enforced when service() was never called in between
    CommandGate g;
    TEST_ASSERT_TRUE(g.submit(1, true, true, 0, 1000));
    TEST_ASSERT_EQUAL_HEX16(WORD_NONE, g.take(true, 1000 + CMD_EXPIRY_US + 1));
    TEST_ASSERT_TRUE(g.submit(1, true, true, 0, 1000));
    TEST_ASSERT_EQUAL_HEX16(WORD_OPEN, g.take(true, 1000 + CMD_EXPIRY_US));
    TEST_ASSERT_EQUAL_HEX16(WORD_NONE, g.take(true, 1000 + CMD_EXPIRY_US));
  }
  {  // through the controller: verified, then the drive does not poll for 2.1 s
    Rig r = live_rig();
    TEST_ASSERT_EQUAL(0, r.command(SIGNED_CMD_OPEN));
    TEST_ASSERT_TRUE(r.c.command_pending());
    for (int i = 0; i < 21; i++) {
      r.advance(100000 - 5 * 521);
      r.bus(broadcast(0, 0x0002));
    }
    TEST_ASSERT_FALSE(r.c.command_pending());
    r.bus(status_request(0));
    TEST_ASSERT_EQUAL_HEX16(WORD_NONE, reply_word(r.last_reply()));
  }
}

static void test_gate_rejected_while_bus_not_alive() {
  CommandGate g;
  TEST_ASSERT_FALSE(g.submit(1, true, false, 0x0002, 1000));
  TEST_ASSERT_FALSE(g.pending());

  // Controller: never saw a broadcast
  Rig r;
  r.set_jumper(true);
  Bytes nonce;
  TEST_ASSERT_EQUAL(0, r.challenge(&nonce));
  TEST_ASSERT_EQUAL((int)AuthCode::BusDown,
                    r.send_signed(signed_frame(nonce, 0, 1, sign_command(0, nonce, 1, 0)), false));
  TEST_ASSERT_EQUAL_UINT32(0, r.crypto->jobs);  // not even verified
  r.bus(status_request(0));
  TEST_ASSERT_EQUAL_HEX16(WORD_NONE, reply_word(r.last_reply()));

  // bus silent for 4 s before the command arrives
  r.bus(broadcast(0, 0x0002));
  r.advance(4000000);
  TEST_ASSERT_EQUAL(0, r.challenge(&nonce));
  TEST_ASSERT_EQUAL((int)AuthCode::BusDown,
                    r.send_signed(signed_frame(nonce, 0, 1, sign_command(0, nonce, 1, 0)), false));
  r.bus(broadcast(1, 0x0002));
  r.bus(status_request(1));
  TEST_ASSERT_EQUAL_HEX16(WORD_NONE, reply_word(r.last_reply()));

  // bus dies while the signature is being checked: valid, but not delivered
  r.crypto->verify_us = 2800000;  // verdict after the bus-alive window has closed
  r.bus(broadcast(2, 0x0002));
  r.advance(500000);
  TEST_ASSERT_EQUAL(0, r.challenge(&nonce));
  TEST_ASSERT_EQUAL((int)AuthCode::BusDown,
                    r.send_signed(signed_frame(nonce, 0, 1, sign_command(0, nonce, 1, 0)), false));
  TEST_ASSERT_EQUAL_UINT32(1, r.crypto->jobs);
  TEST_ASSERT_FALSE(r.c.command_pending());
}

static void test_gate_rejected_while_cmd_en_off() {
  CommandGate g;
  for (int a = 0; a < 8; a++) TEST_ASSERT_FALSE(g.submit((uint8_t)a, false, true, 0x0040, 1000));
  TEST_ASSERT_TRUE(g.submit(1, true, true, 0x0040, 1000));
  g.service(false, 1001);  // jumper opened while a command is pending
  TEST_ASSERT_FALSE(g.pending());
  TEST_ASSERT_TRUE(g.submit(1, true, true, 0x0040, 2000));
  TEST_ASSERT_EQUAL_HEX16(WORD_NONE, g.take(false, 2001));

  // Controller, jumper open from the start: the link is deaf and mute
  Rig r;
  r.bus(broadcast(0, 0x0040));
  r.esp(challenge_request());
  r.advance(100000);
  TEST_ASSERT_EQUAL_UINT32(0, r.auth_frames.size());
  TEST_ASSERT_EQUAL_UINT32(0, r.crypto->nonces_taken);

  // jumper opened while a verified command waits for the drive
  r.set_jumper(true);
  r.broadcast_frame = broadcast(0, 0x0040);
  r.bus(r.broadcast_frame);
  TEST_ASSERT_EQUAL(0, r.command(SIGNED_CMD_OPEN));
  TEST_ASSERT_TRUE(r.c.command_pending());
  r.set_jumper(false);
  TEST_ASSERT_FALSE(r.c.command_pending());
  r.bus(status_request(0));
  TEST_ASSERT_EQUAL_HEX16(WORD_NONE, reply_word(r.last_reply()));

  // jumper opened while the signature is being checked: the verdict is dropped
  r.set_jumper(true);
  r.bus(r.broadcast_frame);
  Bytes nonce;
  TEST_ASSERT_EQUAL(0, r.challenge(&nonce));
  size_t frames = r.auth_frames.size();
  r.esp(signed_frame(nonce, 0, 1, sign_command(0, nonce, 1, 0)));
  TEST_ASSERT_TRUE(r.c.verifying());
  r.jumper = false;
  r.advance(60000);
  r.jumper = true;
  r.advance(60000);
  for (int i = 0; i < 10; i++) {
    r.advance(100000);
    r.bus(r.broadcast_frame);
  }
  TEST_ASSERT_FALSE(r.c.command_pending());
  TEST_ASSERT_EQUAL_UINT32(frames, r.auth_frames.size());
  r.bus(status_request(0));
  TEST_ASSERT_EQUAL_HEX16(WORD_NONE, reply_word(r.last_reply()));

  // jumper opened between challenge and command: the challenge is gone
  TEST_ASSERT_EQUAL(0, r.challenge(&nonce));
  r.set_jumper(false);
  r.set_jumper(true);
  r.bus(r.broadcast_frame);
  TEST_ASSERT_EQUAL((int)AuthCode::NoChallenge,
                    r.send_signed(signed_frame(nonce, 0, 1, sign_command(0, nonce, 1, 0))));

  // half a frame before the jumper opens, the rest after it closes again
  TEST_ASSERT_EQUAL(0, r.challenge(&nonce));
  const Bytes f = signed_frame(nonce, 0, 1, sign_command(0, nonce, 1, 0));
  frames = r.auth_frames.size();
  r.esp(Bytes(f.begin(), f.begin() + 40));
  r.jumper = false;
  r.advance(60000);
  r.jumper = true;
  r.advance(60000);
  r.esp(Bytes(f.begin() + 40, f.end()));
  r.advance(500000);
  TEST_ASSERT_EQUAL_UINT32(frames, r.auth_frames.size());
  TEST_ASSERT_FALSE(r.c.command_pending());
}

// ------------------------------------------------------------- signed commands
static void test_auth_frame_vectors() {
  uint8_t nonce[NONCE_LEN];
  for (size_t i = 0; i < NONCE_LEN; i++) nonce[i] = (uint8_t)(i + 1);
  uint8_t c[ESP_CHALLENGE_FRAME_LEN];
  TEST_ASSERT_EQUAL_UINT32(22, build_esp_challenge_frame(AuthCode::Ok, nonce, c));
  // 55 10 12 | code | nonce 01..10 | lifetime 30 s | sum
  ASSERT_BYTES(Bytes({0x55, 0x10, 0x12, 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                      16, 0x1E, 0x1D}),
               Bytes(c, c + sizeof c));
  uint8_t r[ESP_RESULT_FRAME_LEN];
  TEST_ASSERT_EQUAL_UINT32(9, build_esp_result_frame(AuthCode::BadSignature, nonce, r));
  ASSERT_BYTES(Bytes({0x55, 0x11, 0x05, 0x01, 1, 2, 3, 4, 0x76}), Bytes(r, r + sizeof r));
  ASSERT_BYTES(Bytes({0x55, 0x10, 0x00, 0x65}), challenge_request());
  TEST_ASSERT_EQUAL_UINT32(86, signed_frame(Bytes(16), 0, 1, Bytes(64)).size());
  TEST_ASSERT_EQUAL_UINT32(34, SIGNED_MSG_LEN);
  TEST_ASSERT_EQUAL_UINT32(30, CHALLENGE_LIFETIME_US / 1000000);
}

static void test_auth_open_and_close_by_both_phones() {
  for (int phone = 0; phone < 2; phone++) {
    Rig r = live_rig(0x0002);
    Bytes nonce;
    TEST_ASSERT_EQUAL(0, r.challenge(&nonce));
    TEST_ASSERT_TRUE(r.c.challenge_live());
    // challenge frame: code 0, the nonce, lifetime in seconds
    TEST_ASSERT_EQUAL_UINT8(30, r.auth_frames.back()[4 + NONCE_LEN]);
    const Bytes f = signed_frame(nonce, (uint8_t)phone, SIGNED_CMD_OPEN,
                                 sign_command(phone, nonce, SIGNED_CMD_OPEN, (uint8_t)phone));
    r.esp(f);
    TEST_ASSERT_TRUE(r.c.verifying());
    TEST_ASSERT_FALSE(r.c.command_pending());  // nothing before the verdict
    r.advance(250000);
    TEST_ASSERT_FALSE(r.c.command_pending());
    r.advance(100000);
    TEST_ASSERT_TRUE(r.c.command_pending());
    // result frame: code 0, first four bytes of the nonce
    TEST_ASSERT_EQUAL_UINT8(0, r.auth_frames.back()[3]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(nonce.data(), &r.auth_frames.back()[4], RESULT_TAG_LEN);
    r.bus(status_request(0));
    TEST_ASSERT_EQUAL_HEX16(WORD_OPEN, reply_word(r.last_reply()));

    TEST_ASSERT_EQUAL(0, r.command(SIGNED_CMD_CLOSE, phone));
    r.bus(status_request(1));
    TEST_ASSERT_EQUAL_HEX16(WORD_CLOSE, reply_word(r.last_reply()));
    r.bus(status_request(2));
    TEST_ASSERT_EQUAL_HEX16(WORD_NONE, reply_word(r.last_reply()));
  }
}

// Whatever is wrong with a signed frame: its code, and never a command.
static int refused(Rig& r, const Bytes& frame) {
  const int code = r.send_signed(frame);
  TEST_ASSERT_FALSE(r.c.command_pending());
  r.bus(status_request(5));
  TEST_ASSERT_EQUAL_HEX16(WORD_NONE, reply_word(r.last_reply()));
  return code;
}

static void test_auth_bad_signatures() {
  Rig r = live_rig();
  Bytes nonce;
  // a signature with one bit flipped, in r and in s
  for (size_t bit : {0u, 255u, 256u, 511u}) {
    TEST_ASSERT_EQUAL(0, r.challenge(&nonce));
    Bytes sig = sign_command(0, nonce, 1, 0);
    sig[bit / 8] ^= (uint8_t)(1u << (bit % 8));
    TEST_ASSERT_EQUAL((int)AuthCode::BadSignature, refused(r, signed_frame(nonce, 0, 1, sig)));
  }
  // signed "close", sent as "open" (and the other way round)
  TEST_ASSERT_EQUAL(0, r.challenge(&nonce));
  TEST_ASSERT_EQUAL((int)AuthCode::BadSignature,
                    refused(r, signed_frame(nonce, 0, 1, sign_command(0, nonce, 2, 0))));
  TEST_ASSERT_EQUAL(0, r.challenge(&nonce));
  TEST_ASSERT_EQUAL((int)AuthCode::BadSignature,
                    refused(r, signed_frame(nonce, 0, 2, sign_command(0, nonce, 1, 0))));
  // phone 0 claims slot 1, with and without signing for slot 1
  TEST_ASSERT_EQUAL(0, r.challenge(&nonce));
  TEST_ASSERT_EQUAL((int)AuthCode::BadSignature,
                    refused(r, signed_frame(nonce, 1, 1, sign_command(0, nonce, 1, 1))));
  TEST_ASSERT_EQUAL(0, r.challenge(&nonce));
  TEST_ASSERT_EQUAL((int)AuthCode::BadSignature,
                    refused(r, signed_frame(nonce, 1, 1, sign_command(0, nonce, 1, 0))));
  // a stranger's key
  uint8_t pub[64], priv[32], msg[SIGNED_MSG_LEN], hash[32], sig[64];
  uECC_make_key(pub, priv, uECC_secp256r1());
  TEST_ASSERT_EQUAL(0, r.challenge(&nonce));
  authcrypto::build_signed_message(nonce.data(), 1, 0, msg);
  authcrypto::sha256(msg, sizeof msg, hash);
  uECC_sign(priv, hash, sizeof hash, sig, uECC_secp256r1());
  TEST_ASSERT_EQUAL((int)AuthCode::BadSignature,
                    refused(r, signed_frame(nonce, 0, 1, Bytes(sig, sig + 64))));
  // all zero, all ones
  TEST_ASSERT_EQUAL(0, r.challenge(&nonce));
  TEST_ASSERT_EQUAL((int)AuthCode::BadSignature, refused(r, signed_frame(nonce, 0, 1, Bytes(64, 0x00))));
  TEST_ASSERT_EQUAL(0, r.challenge(&nonce));
  TEST_ASSERT_EQUAL((int)AuthCode::BadSignature, refused(r, signed_frame(nonce, 0, 1, Bytes(64, 0xFF))));
  // a slot without a key
  for (uint8_t slot : {2, 3, 7, 8, 128, 255}) {
    TEST_ASSERT_EQUAL(0, r.challenge(&nonce));
    TEST_ASSERT_EQUAL((int)AuthCode::UnknownKey,
                      refused(r, signed_frame(nonce, slot, 1, sign_command(0, nonce, 1, slot))));
  }
  // after all that an honest command still works
  TEST_ASSERT_EQUAL(0, r.command(SIGNED_CMD_OPEN));
  TEST_ASSERT_TRUE(r.c.command_pending());
}

// Only open and close exist, even for a phone that signs something else correctly.
static void test_auth_only_open_and_close() {
  Rig r = live_rig(0x0040);  // moving, so the gate itself would take a stop
  for (int cmd = 0; cmd < 256; cmd++) {
    if (cmd == SIGNED_CMD_OPEN || cmd == SIGNED_CMD_CLOSE) continue;
    Bytes nonce;
    TEST_ASSERT_EQUAL(0, r.challenge(&nonce));
    const unsigned jobs = r.crypto->jobs;
    r.esp(signed_frame(nonce, 0, (uint8_t)cmd, sign_command(0, nonce, (uint8_t)cmd, 0)));
    r.advance(2000);
    TEST_ASSERT_EQUAL_UINT8((uint8_t)AuthCode::BadCommand, r.auth_frames.back()[3]);
    TEST_ASSERT_EQUAL_UINT32(jobs, r.crypto->jobs);
    TEST_ASSERT_FALSE(r.c.command_pending());
    TEST_ASSERT_FALSE(r.c.challenge_live());  // and the challenge is used up
  }
}

static void test_auth_replay_and_single_use() {
  Rig r = live_rig();
  // no challenge was ever issued
  Bytes nonce(NONCE_LEN, 0);
  TEST_ASSERT_EQUAL((int)AuthCode::NoChallenge,
                    refused(r, signed_frame(nonce, 0, 1, sign_command(0, nonce, 1, 0))));
  TEST_ASSERT_EQUAL_UINT32(0, r.crypto->jobs);

  // a recorded good frame, sent again: at once, and after the door answered
  TEST_ASSERT_EQUAL(0, r.challenge(&nonce));
  const Bytes good = signed_frame(nonce, 0, 1, sign_command(0, nonce, 1, 0));
  TEST_ASSERT_EQUAL(0, r.send_signed(good));
  r.bus(status_request(0));
  TEST_ASSERT_EQUAL_HEX16(WORD_OPEN, reply_word(r.last_reply()));
  for (int i = 0; i < 3; i++) TEST_ASSERT_EQUAL((int)AuthCode::NoChallenge, refused(r, good));
  // also not after a new challenge was issued (other nonce), which stays usable
  Bytes nonce2;
  TEST_ASSERT_EQUAL(0, r.challenge(&nonce2));
  TEST_ASSERT_TRUE(nonce != nonce2);
  TEST_ASSERT_EQUAL((int)AuthCode::NoChallenge, refused(r, good));
  TEST_ASSERT_TRUE(r.c.challenge_live());
  TEST_ASSERT_EQUAL(0, r.send_signed(signed_frame(nonce2, 1, 2, sign_command(1, nonce2, 2, 1))));

  // a failed attempt uses the challenge up too: the right signature comes too late
  TEST_ASSERT_EQUAL(0, r.challenge(&nonce));
  Bytes bad = sign_command(0, nonce, 1, 0);
  bad[10] ^= 1;
  r.bus(status_request(1));  // takes the "close" from above
  TEST_ASSERT_EQUAL((int)AuthCode::BadSignature, refused(r, signed_frame(nonce, 0, 1, bad)));
  TEST_ASSERT_EQUAL((int)AuthCode::NoChallenge,
                    refused(r, signed_frame(nonce, 0, 1, sign_command(0, nonce, 1, 0))));

  // a newer challenge replaces the older one
  Bytes n1, n2;
  TEST_ASSERT_EQUAL(0, r.challenge(&n1));
  TEST_ASSERT_EQUAL(0, r.challenge(&n2));
  TEST_ASSERT_EQUAL((int)AuthCode::NoChallenge,
                    refused(r, signed_frame(n1, 0, 1, sign_command(0, n1, 1, 0))));
  TEST_ASSERT_EQUAL(0, r.send_signed(signed_frame(n2, 0, 1, sign_command(0, n2, 1, 0))));
}

static void test_auth_challenge_expiry() {
  for (int late = 0; late < 2; late++) {
    Rig r = live_rig();
    Bytes nonce;
    TEST_ASSERT_EQUAL(0, r.challenge(&nonce));
    const Bytes f = signed_frame(nonce, 0, 1, sign_command(0, nonce, 1, 0));
    // the frame takes 86 * 521 us; aim its last byte just before / after the limit
    const uint64_t issued = r.now - 2000;
    const uint64_t target = issued + CHALLENGE_LIFETIME_US + (late ? 3000 : -3000);
    while (r.now + 100000 < target - f.size() * 521) {
      r.advance(100000 - 5 * 521);
      r.bus(r.broadcast_frame);
    }
    r.advance(target - f.size() * 521 - r.now);
    TEST_ASSERT_EQUAL(late ? (int)AuthCode::NoChallenge : (int)AuthCode::Ok, r.send_signed(f));
    TEST_ASSERT_EQUAL(!late, r.c.command_pending());
  }
  // an unused challenge dies by itself
  Rig r = live_rig();
  TEST_ASSERT_EQUAL(0, r.challenge());
  r.advance(CHALLENGE_LIFETIME_US - 100000);
  TEST_ASSERT_TRUE(r.c.challenge_live());
  r.advance(200000);
  TEST_ASSERT_FALSE(r.c.challenge_live());
}

static void test_auth_busy_and_verifier_timeout() {
  Rig r = live_rig();
  Bytes nonce;
  TEST_ASSERT_EQUAL(0, r.challenge(&nonce));
  const Bytes good = signed_frame(nonce, 0, 1, sign_command(0, nonce, 1, 0));
  r.esp(good);
  TEST_ASSERT_TRUE(r.c.verifying());
  // while core 1 works: a second command and a challenge request are turned away
  r.esp(good);
  r.advance(2000);
  TEST_ASSERT_EQUAL_UINT8((uint8_t)AuthCode::Busy, r.auth_frames.back()[3]);
  TEST_ASSERT_EQUAL_UINT8(ESP_CMD_SIGNED, r.auth_frames.back()[1]);
  r.esp(challenge_request());
  r.advance(2000);
  TEST_ASSERT_EQUAL_UINT8((uint8_t)AuthCode::Busy, r.auth_frames.back()[3]);
  TEST_ASSERT_EQUAL_UINT8(ESP_CMD_CHALLENGE, r.auth_frames.back()[1]);
  TEST_ASSERT_EQUAL_UINT32(1, r.crypto->jobs);
  // the first one is not disturbed
  r.advance(300000);
  TEST_ASSERT_EQUAL_UINT8((uint8_t)AuthCode::Ok, r.auth_frames.back()[3]);
  TEST_ASSERT_TRUE(r.c.command_pending());
  r.bus(status_request(0));
  TEST_ASSERT_EQUAL_HEX16(WORD_OPEN, reply_word(r.last_reply()));

  // core 1 never answers: "not ready" after 3 s, no command, bus replies go on
  r.crypto->stuck = true;
  TEST_ASSERT_EQUAL(0, r.challenge(&nonce));
  const size_t replies = r.replies.size();
  const size_t frames = r.auth_frames.size();
  r.esp(signed_frame(nonce, 0, 1, sign_command(0, nonce, 1, 0)));
  TEST_ASSERT_TRUE(r.c.verifying());
  const uint64_t t0 = r.now;
  int code = -1;
  while (r.now - t0 < 4000000 && r.auth_frames.size() == frames) {
    r.advance(100000 - 9 * 521);
    r.bus(r.broadcast_frame);
    r.bus(status_request(3));
  }
  if (r.auth_frames.size() > frames) code = r.auth_frames.back()[3];
  TEST_ASSERT_EQUAL((int)AuthCode::NotReady, code);
  TEST_ASSERT_TRUE(r.now - t0 > VERIFY_TIMEOUT_US && r.now - t0 < VERIFY_TIMEOUT_US + 200000);
  TEST_ASSERT_TRUE(r.replies.size() - replies >= 29);
  TEST_ASSERT_FALSE(r.c.command_pending());
  // the verdict arriving after all ("valid") is not acted on
  r.crypto->stuck = false;
  r.crypto->job_stuck = false;
  TEST_ASSERT_TRUE(r.crypto->finished() && r.crypto->verdict == Verdict::Valid);
  r.advance(500000);
  TEST_ASSERT_FALSE(r.c.command_pending());
  r.bus(r.broadcast_frame);
  TEST_ASSERT_EQUAL(0, r.command(SIGNED_CMD_CLOSE));
}

static void test_auth_no_nonce_no_challenge() {
  Rig r = live_rig();
  r.crypto->nonce_ready = false;
  TEST_ASSERT_EQUAL((int)AuthCode::NotReady, r.challenge());
  TEST_ASSERT_FALSE(r.c.challenge_live());
  // the frame carries no nonce
  for (size_t i = 0; i < NONCE_LEN; i++) TEST_ASSERT_EQUAL_UINT8(0, r.auth_frames.back()[4 + i]);
  Bytes zero(NONCE_LEN, 0);
  TEST_ASSERT_EQUAL((int)AuthCode::NoChallenge,
                    refused(r, signed_frame(zero, 0, 1, sign_command(0, zero, 1, 0))));
  // a live challenge survives a request that could not be served
  r.crypto->nonce_ready = true;
  Bytes nonce;
  TEST_ASSERT_EQUAL(0, r.challenge(&nonce));
  r.crypto->nonce_ready = false;
  TEST_ASSERT_EQUAL((int)AuthCode::NotReady, r.challenge());
  TEST_ASSERT_EQUAL(0, r.send_signed(signed_frame(nonce, 0, 1, sign_command(0, nonce, 1, 0))));

  // a controller without any crypto port
  Controller c;
  uint64_t t = 1000;
  c.tick(true, t);
  c.tick(true, t += 60000);
  for (uint8_t b : challenge_request()) c.on_esp_byte(b, t += 521);
  uint8_t f[ESP_TX_FRAME_MAX];
  TEST_ASSERT_EQUAL_UINT32(ESP_CHALLENGE_FRAME_LEN, c.poll_auth_frame(f));
  TEST_ASSERT_EQUAL_UINT8((uint8_t)AuthCode::NotReady, f[3]);
  TEST_ASSERT_EQUAL_UINT32(0, c.poll_auth_frame(f));
}

// The status frame is never held up by answers to the phone.
static void test_auth_status_frame_goes_first() {
  Rig r = live_rig(0x0002);
  for (int i = 0; i < 20; i++) r.esp(challenge_request());  // a flood of requests
  r.c.on_bus_byte(0, r.now);                                  // (keeps the matcher busy)
  for (uint8_t x : broadcast(3, 0x0040)) r.c.on_bus_byte(x, r.now += 521);
  uint8_t f[ESP_TX_FRAME_MAX];
  TEST_ASSERT_TRUE(r.c.poll_status_frame(r.now, f));  // the change goes out first
  ASSERT_BYTES(Bytes({0x55, 0x00, 0x02, 0x40, 0x00, 0x97}), Bytes(f, f + ESP_STATUS_FRAME_LEN));
}

static void test_debounce() {
  Debouncer d;
  uint64_t t = 0;
  TEST_ASSERT_FALSE(d.state());
  // bouncing contact never switches
  for (int i = 0; i < 100; i++) {
    d.update(i & 1, t += 10000);
    TEST_ASSERT_FALSE(d.state());
  }
  d.update(false, t += 1000);
  d.update(true, t += 1000);
  d.update(true, t += 49000);
  TEST_ASSERT_FALSE(d.state());
  d.update(true, t += 1000);
  TEST_ASSERT_TRUE(d.state());
  d.update(false, t += 1000);
  d.update(false, t += 49999);
  TEST_ASSERT_TRUE(d.state());
  d.update(true, t += 1);  // glitch back resets the timer
  d.update(false, t += 1);
  d.update(false, t += 49999);
  TEST_ASSERT_TRUE(d.state());
  d.update(false, t += 1);
  TEST_ASSERT_FALSE(d.state());
}

// ----------------------------------------------------------------- ESP decoder
static bool feed(EspDecoder& d, const Bytes& b, uint64_t& t, EspFrame& f, uint64_t step = 521) {
  bool any = false;
  for (uint8_t x : b) any |= d.push(x, t += step, f);
  return any;
}

static void test_decoder_rejects() {
  EspDecoder d;
  EspFrame f;
  uint64_t t = 0;
  TEST_ASSERT_FALSE(feed(d, {0x55, 0x01, 0x01, 0x01, 0x59}, t, f));        // bad checksum
  TEST_ASSERT_FALSE(feed(d, {0x55, 0x01, 0x53, 0x01, 0xAA}, t, f));        // length 83
  TEST_ASSERT_FALSE(feed(d, {0x55, 0x01, 0xFF, 0x01, 0x56}, t, f));        // length 255
  TEST_ASSERT_FALSE(feed(d, {0x54, 0x01, 0x01, 0x01, 0x57}, t, f));        // wrong sync
  TEST_ASSERT_FALSE(feed(d, {0xAA, 0x01, 0x01, 0x01, 0xAD}, t, f));        // wrong sync
  t += 100000;
  TEST_ASSERT_TRUE(feed(d, {0x55, 0x01, 0x01, 0x01, 0x58}, t, f));         // still works
}

static void test_decoder_inter_byte_timeout() {
  EspDecoder d;
  EspFrame f;
  uint64_t t = 0;
  TEST_ASSERT_FALSE(feed(d, {0x55, 0x01, 0x01}, t, f));
  t += ESP_FRAME_GAP_US + 1;
  TEST_ASSERT_FALSE(feed(d, {0x01, 0x58}, t, f));
  // exactly at the limit the frame is still accepted
  TEST_ASSERT_FALSE(feed(d, {0x55, 0x01, 0x01}, t, f));
  t += ESP_FRAME_GAP_US - 521;
  TEST_ASSERT_TRUE(feed(d, {0x01, 0x58}, t, f));
  // after a timeout a new frame can start with the very next byte
  TEST_ASSERT_FALSE(feed(d, {0x55, 0x01}, t, f));
  t += 50000;
  TEST_ASSERT_TRUE(feed(d, {0x55, 0x01, 0x01, 0x02, 0x59}, t, f));
  TEST_ASSERT_EQUAL_UINT8(2, f.data[0]);
}

static void test_decoder_other_frames_are_ignored_by_controller() {
  Rig r = live_rig();
  r.esp({0x55, 0x00, 0x02, 0x12, 0x02, 0x6B});        // a status frame
  r.esp({0x55, 0x02, 0x01, 0x01, 0x59});              // command byte 2
  r.esp({0x55, 0x01, 0x02, 0x01, 0x01, 0x5A});        // command 1 with length 2
  r.esp({0x55, 0x01, 0x00, 0x56});                    // command 1 with length 0
  r.esp(esp_frame(ESP_CMD_CHALLENGE, {0x00}));        // challenge request with data
  r.esp(esp_frame(ESP_CMD_SIGNED, Bytes(81, 1)));     // signed command one byte short
  r.esp(esp_frame(ESP_CMD_SIGNED, {}));
  r.esp(esp_frame(0x12, Bytes(82, 1)));               // unknown command, full length
  r.advance(100000);
  TEST_ASSERT_FALSE(r.c.command_pending());
  TEST_ASSERT_EQUAL_UINT32(0, r.auth_frames.size());
  TEST_ASSERT_EQUAL_UINT32(0, r.crypto->nonces_taken);
  r.bus(status_request(0));
  TEST_ASSERT_EQUAL_HEX16(WORD_NONE, reply_word(r.last_reply()));
  TEST_ASSERT_EQUAL(0, r.challenge());  // decoder is still in sync
}

static void test_decoder_max_length_frame() {
  EspDecoder d;
  EspFrame f;
  uint64_t t = 0;
  Bytes data;
  for (int i = 0; i < 82; i++) data.push_back((uint8_t)(i + 1));
  TEST_ASSERT_TRUE(feed(d, esp_frame(0x07, data), t, f));
  TEST_ASSERT_EQUAL_UINT8(82, f.len);
  TEST_ASSERT_EQUAL_UINT8(1, f.data[0]);
  TEST_ASSERT_EQUAL_UINT8(82, f.data[81]);
  // one more is refused at the length byte; the decoder resyncs on the next frame
  data.push_back(83);
  TEST_ASSERT_FALSE(feed(d, esp_frame(0x07, data), t, f));
  t += 100000;
  TEST_ASSERT_TRUE(feed(d, {0x55, 0x01, 0x01, 0x01, 0x58}, t, f));
}

// ---------------------------------------------------------------- status frames
static void test_status_frames_to_esp() {
  Rig r;
  r.advance(5000000);
  TEST_ASSERT_EQUAL_UINT32(0, r.status_frames.size());  // never before the first broadcast
  r.bus(broadcast(0, 0x0002));
  TEST_ASSERT_EQUAL_UINT32(1, r.status_frames.size());
  ASSERT_BYTES(Bytes({0x55, 0x00, 0x02, 0x02, 0x00, 0x59}), r.status_frames.back());
  // unchanged: one per second
  uint64_t t0 = r.now;
  while (r.now - t0 < 10000000) {
    r.advance(50000 - 5 * 521);
    r.bus(broadcast(0, 0x0002));
  }
  TEST_ASSERT_EQUAL_UINT32(11, r.status_frames.size());
  // change: at once
  r.bus(broadcast(0, 0x0212));
  TEST_ASSERT_EQUAL_UINT32(12, r.status_frames.size());
  ASSERT_BYTES(Bytes({0x55, 0x00, 0x02, 0x12, 0x02, 0x6B}), r.status_frames.back());
  // silence: frames stop after 3 s
  r.advance(2900000);
  size_t n = r.status_frames.size();
  TEST_ASSERT_TRUE(n >= 14 && n <= 15);
  r.advance(5000000);
  TEST_ASSERT_EQUAL_UINT32(n, r.status_frames.size());
  // resume with the first broadcast
  r.bus(broadcast(0, 0x0212));
  TEST_ASSERT_EQUAL_UINT32(n + 1, r.status_frames.size());
}

// ------------------------------------------------------------------------ fuzz
static void test_fuzz_bus_matcher() {
  std::mt19937 rng(20261115);
  Controller c;
  uint8_t w[5] = {0, 0, 0, 0, 0};
  size_t fill = 0;
  uint64_t t = 0;
  unsigned replies = 0, broadcasts = 0, requests_injected = 0;
  for (int i = 0; i < 1000000; i++) {
    // now and then splice in a real request so the positive path is fuzzed too
    Bytes burst;
    if (rng() % 5000 == 0) {
      burst = (rng() & 1) ? status_request((uint8_t)(rng() & 15)) : bus_scan((uint8_t)(rng() & 15));
      requests_injected++;
    } else {
      burst.push_back((uint8_t)rng());
    }
    for (uint8_t b : burst) {
      memmove(w, w + 1, 4);
      w[4] = b;
      if (fill < 5) fill++;
      BusEvent ev = c.on_bus_byte(b, t += 521);
      // oracle: what a CRC-valid frame at the end of the stream looks like
      bool bc = fill >= 5 && w[0] == 0x00 && (w[1] & 0x0F) == 2 && oracle_crc(w, 5) == 0;
      bool scan = fill >= 5 && w[0] == 0x28 && (w[1] & 0x0F) == 2 && w[2] == 0x01 &&
                  w[3] == 0x80 && oracle_crc(w, 5) == 0;
      bool req = fill >= 4 && w[1] == 0x28 && (w[2] & 0x0F) == 1 && w[3] == 0x20 &&
                 oracle_crc(w + 1, 4) == 0;
      BusEvent want = bc ? BusEvent::Broadcast
                         : scan ? BusEvent::BusScan : req ? BusEvent::StatusRequest : BusEvent::None;
      TEST_ASSERT_EQUAL_INT((int)want, (int)ev);
      if (ev == BusEvent::Broadcast) broadcasts++;
      TEST_ASSERT_EQUAL(scan || req, c.reply_pending());
      if (c.reply_pending()) {
        uint8_t out[BUS_REPLY_MAX];
        size_t n = c.build_reply(c.reply_due_us(), out);
        TEST_ASSERT_TRUE(n == 5 || n == 6);
        TEST_ASSERT_EQUAL_HEX8(0, oracle_crc(out, n));
        if (n == 6) TEST_ASSERT_EQUAL_HEX16(WORD_NONE, (uint16_t)(out[3] | (out[4] << 8)));  // S3
        c.on_tx_done();
        fill = 0;
        replies++;
      }
    }
  }
  TEST_ASSERT_TRUE(replies >= requests_injected);
  TEST_ASSERT_TRUE(requests_injected > 100);
  printf("fuzz bus: %u replies (%u injected requests), %u broadcasts\n", replies,
         requests_injected, broadcasts);
}

// Random bytes on the ESP link, and the verifier replaced by one that calls
// everything valid: still no command, because no random frame carries the nonce
// of a live challenge.
static void test_fuzz_esp_decoder() {
  std::mt19937 rng(424242);
  Rig r = live_rig(0x0040);
  r.crypto->always_valid = true;
  r.crypto->verify_us = 0;
  EspDecoder d;
  EspFrame f;
  unsigned frames = 0, challenge_requests = 0;
  uint64_t t = r.now;
  for (int i = 0; i < 1000000; i++) {
    uint8_t b = (uint8_t)rng();
    t += 521;
    r.c.on_bus_byte(0xFF, t);  // keeps nothing alive; just to advance
    if ((i % 1000) == 0) {
      // keep the bus alive so that a decoded command would really be accepted
      for (uint8_t x : broadcast(0, 0x0040)) r.c.on_bus_byte(x, t);
    }
    r.c.tick(true, t);
    r.c.on_esp_byte(b, t);
    if (d.push(b, t, f)) {
      frames++;
      if (f.cmd == ESP_CMD_CHALLENGE && f.len == 0) challenge_requests++;
    }
    TEST_ASSERT_FALSE(r.c.command_pending());
    TEST_ASSERT_FALSE(r.c.verifying());
  }
  TEST_ASSERT_EQUAL_UINT32(0, r.crypto->jobs);
  printf("fuzz esp: %u checksum-valid frames, %u challenge requests, 0 commands\n", frames,
         challenge_requests);
}

// A good signed frame with one byte changed (checksum repaired) never opens
// the door, wherever the change is. Real verifier.
static void test_fuzz_mutated_signed_frames() {
  std::mt19937 rng(77);
  Rig r = live_rig();
  unsigned by_code[8] = {0};
  for (int i = 0; i < 400; i++) {
    Bytes nonce;
    TEST_ASSERT_EQUAL(0, r.challenge(&nonce));
    Bytes f = signed_frame(nonce, 0, 1, sign_command(0, nonce, 1, 0));
    const size_t pos = 3 + (i < 82 ? (size_t)i : rng() % 82);  // every data byte at least once
    uint8_t delta = (uint8_t)(rng() | 1);
    f[pos] ^= delta;
    uint8_t sum = 0;
    for (size_t k = 0; k + 1 < f.size(); k++) sum = (uint8_t)(sum + f[k]);
    f.back() = sum;
    const int code = r.send_signed(f);
    TEST_ASSERT_TRUE(code >= 1 && code <= 7);
    by_code[code]++;
    TEST_ASSERT_FALSE(r.c.command_pending());
  }
  printf("fuzz signed: bad signature %u, no challenge %u, unknown key %u, bad command %u\n",
         by_code[1], by_code[2], by_code[3], by_code[4]);
  TEST_ASSERT_TRUE(by_code[1] > 200 && by_code[2] > 20 && by_code[3] > 0 && by_code[4] > 0);
}

int main(int, char**) {
  UNITY_BEGIN();
  RUN_TEST(test_crc_matches_upstream_examples);
  RUN_TEST(test_crc_matches_upstream_table);
  RUN_TEST(test_bus_vectors_broadcast);
  RUN_TEST(test_bus_vectors_scan);
  RUN_TEST(test_bus_vectors_status_request);
  RUN_TEST(test_bus_rejects_bad_frames);
  RUN_TEST(test_bus_leading_break_byte);
  RUN_TEST(test_bus_realistic_stream_with_echo);
  RUN_TEST(test_counter_wrap_all_values);
  RUN_TEST(test_reply_timing_and_late_drop);
  RUN_TEST(test_bus_alive_window);
  RUN_TEST(test_time_slightly_in_the_past);
  RUN_TEST(test_esp_status_vectors);
  RUN_TEST(test_legacy_unsigned_commands_are_ignored);
  RUN_TEST(test_gate_every_action_code);
  RUN_TEST(test_gate_soft_stop_condition);
  RUN_TEST(test_gate_delivered_once_and_newer_replaces_older);
  RUN_TEST(test_gate_expiry);
  RUN_TEST(test_gate_rejected_while_bus_not_alive);
  RUN_TEST(test_gate_rejected_while_cmd_en_off);
  RUN_TEST(test_auth_frame_vectors);
  RUN_TEST(test_auth_open_and_close_by_both_phones);
  RUN_TEST(test_auth_bad_signatures);
  RUN_TEST(test_auth_only_open_and_close);
  RUN_TEST(test_auth_replay_and_single_use);
  RUN_TEST(test_auth_challenge_expiry);
  RUN_TEST(test_auth_busy_and_verifier_timeout);
  RUN_TEST(test_auth_no_nonce_no_challenge);
  RUN_TEST(test_auth_status_frame_goes_first);
  RUN_TEST(test_debounce);
  RUN_TEST(test_decoder_rejects);
  RUN_TEST(test_decoder_inter_byte_timeout);
  RUN_TEST(test_decoder_other_frames_are_ignored_by_controller);
  RUN_TEST(test_decoder_max_length_frame);
  RUN_TEST(test_status_frames_to_esp);
  RUN_TEST(test_fuzz_bus_matcher);
  RUN_TEST(test_fuzz_esp_decoder);
  RUN_TEST(test_fuzz_mutated_signed_frames);
  return UNITY_END();
}
