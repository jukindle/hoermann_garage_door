// Tier 1: host tests for lib/hcp1. Run with: pio test -e native
#include <unity.h>

#include <cstdio>
#include <cstring>
#include <random>
#include <vector>

#include "hcp1.h"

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
// Small harness around Controller: feeds bytes, collects replies like main.cpp.
typedef std::vector<uint8_t> Bytes;

struct Rig {
  Controller c;
  uint64_t now = 1000000;
  bool jumper = false;
  std::vector<Bytes> replies;
  std::vector<Bytes> status_frames;

  void advance(uint64_t us) {
    // tick in 1 ms steps like a fast main loop
    const uint64_t end = now + us;
    while (now < end) {
      now += (end - now > 1000) ? 1000 : (end - now);
      service();
    }
  }
  void service() {
    c.tick(jumper, now);
    uint8_t f[ESP_STATUS_FRAME_LEN];
    if (c.poll_status_frame(now, f)) status_frames.push_back(Bytes(f, f + sizeof f));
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
      c.on_esp_byte(x, now);
      service();
    }
  }
  Bytes last_reply() { return replies.empty() ? Bytes() : replies.back(); }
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
static Bytes esp_cmd(uint8_t action) {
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
  r.bus(broadcast(1, status));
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
    int action;  // -1 = nothing pending
    Bytes reply;
  } v[] = {
      {-1, {0x80, 0xB3, 0x29, 0x00, 0x10, 0x93}},
      {1, {0x80, 0xB3, 0x29, 0x01, 0x10, 0x86}},   // open
      {2, {0x80, 0xB3, 0x29, 0x02, 0x10, 0xB9}},   // close
      {5, {0x80, 0xB3, 0x29, 0x04, 0x10, 0xC7}},   // impulse
      {4, {0x80, 0xB3, 0x29, 0x08, 0x10, 0x3B}},   // light
      {3, {0x80, 0xB3, 0x29, 0x10, 0x10, 0xC4}},   // venting
      {7, {0x80, 0xB3, 0x29, 0xFF, 0x10, 0x44}},   // soft stop (door moving)
      {0, {0x80, 0xB3, 0x29, 0x00, 0x00, 0xE3}},   // emergency stop
  };
  for (auto& t : v) {
    Rig r = live_rig(0x0040);  // opening, so soft stop is allowed
    if (t.action >= 0) r.esp(esp_cmd((uint8_t)t.action));
    r.bus({0x28, 0xA1, 0x20, 0x2E});
    ASSERT_BYTES(t.reply, r.last_reply());
    // delivered once: the next reply is "no action" again
    r.bus({0x28, 0xA1, 0x20, 0x2E});
    ASSERT_BYTES(Bytes({0x80, 0xB3, 0x29, 0x00, 0x10, 0x93}), r.last_reply());
  }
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
  // a command arriving in such a pass is still accepted and does not expire
  c.tick(true, t);
  c.tick(true, t + 60000);
  for (uint8_t b : broadcast(1, 0x0202)) c.on_bus_byte(b, t += 20000);
  for (uint8_t b : esp_cmd(1)) c.on_esp_byte(b, t - 25);
  TEST_ASSERT_TRUE(c.command_pending());
  c.tick(true, t - 50);
  TEST_ASSERT_TRUE(c.command_pending());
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

static void test_esp_command_vectors() {
  const uint8_t chk[8] = {0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E};
  const uint16_t word[8] = {0x0000, 0x1001, 0x1002, 0x1010, 0x1008, 0x1004, 0x1004, 0x10FF};
  for (uint8_t a = 0; a < 8; a++) {
    Bytes frame = {0x55, 0x01, 0x01, a, chk[a]};
    ASSERT_BYTES(esp_cmd(a), frame);
    EspDecoder d;
    EspFrame f;
    bool done = false;
    for (size_t i = 0; i < frame.size(); i++) {
      done = d.push(frame[i], 1000 + i * 521, f);
      if (i + 1 < frame.size()) TEST_ASSERT_FALSE(done);
    }
    TEST_ASSERT_TRUE(done);
    TEST_ASSERT_EQUAL_HEX8(0x01, f.cmd);
    TEST_ASSERT_EQUAL_UINT8(1, f.len);
    TEST_ASSERT_EQUAL_UINT8(a, f.data[0]);

    Rig r = live_rig(0x0060);  // closing, so both soft stops are allowed
    r.esp(frame);
    r.bus(status_request(2));
    TEST_ASSERT_EQUAL_HEX16(word[a], reply_word(r.last_reply()));
  }
}

// ---------------------------------------------------------------- command gate
static void test_gate_every_action_code() {
  for (int a = 0; a < 256; a++) {
    Rig r = live_rig(0x0002);  // closed, not moving
    r.esp(esp_cmd((uint8_t)a));
    r.bus(status_request(0));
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
    TEST_ASSERT_EQUAL_HEX16(want, reply_word(r.last_reply()));
  }
}

static void test_gate_soft_stop_condition() {
  const uint16_t not_moving[] = {0x0000, 0x0001, 0x0002, 0x0020, 0x0080, 0x0010, 0x010A};
  for (uint16_t s : not_moving) {
    for (uint8_t a = 6; a <= 7; a++) {
      Rig r = live_rig(s);
      r.esp(esp_cmd(a));
      r.bus(status_request(0));
      TEST_ASSERT_EQUAL_HEX16(WORD_NONE, reply_word(r.last_reply()));
    }
  }
  const uint16_t moving[] = {0x0040, 0x0060, 0x0148, 0x0068};
  for (uint16_t s : moving) {
    Rig r = live_rig(s);
    r.esp(esp_cmd(6));
    r.bus(status_request(0));
    TEST_ASSERT_EQUAL_HEX16(WORD_IMPULSE, reply_word(r.last_reply()));
    r.esp(esp_cmd(7));
    r.bus(status_request(1));
    TEST_ASSERT_EQUAL_HEX16(WORD_SOFT_STOP, reply_word(r.last_reply()));
  }
}

static void test_gate_delivered_once_and_newer_replaces_older() {
  Rig r = live_rig();
  r.esp(esp_cmd(1));
  r.esp(esp_cmd(2));  // replaces "open"
  r.bus(status_request(0));
  TEST_ASSERT_EQUAL_HEX16(WORD_CLOSE, reply_word(r.last_reply()));
  r.bus(status_request(1));
  TEST_ASSERT_EQUAL_HEX16(WORD_NONE, reply_word(r.last_reply()));
  // an ignored command does not wipe a pending one
  r.esp(esp_cmd(1));
  r.esp(esp_cmd(6));  // soft stop while not moving: ignored
  r.esp(esp_cmd(99));
  r.bus(status_request(2));
  TEST_ASSERT_EQUAL_HEX16(WORD_OPEN, reply_word(r.last_reply()));
  // a bus scan does not consume the command
  r.esp(esp_cmd(1));
  r.bus(bus_scan(3));
  r.bus(status_request(4));
  TEST_ASSERT_EQUAL_HEX16(WORD_OPEN, reply_word(r.last_reply()));
}

static void test_gate_expiry() {
  {
    Rig r = live_rig();
    r.esp(esp_cmd(1));
    for (int i = 0; i < 19; i++) {  // 1.9 s of broadcasts without a status request
      r.advance(100000 - 5 * 521);
      r.bus(broadcast(0, 0x0002));
    }
    r.bus(status_request(0));
    TEST_ASSERT_EQUAL_HEX16(WORD_OPEN, reply_word(r.last_reply()));
  }
  {
    Rig r = live_rig();
    r.esp(esp_cmd(1));
    for (int i = 0; i < 21; i++) {  // 2.1 s
      r.advance(100000 - 5 * 521);
      r.bus(broadcast(0, 0x0002));
    }
    TEST_ASSERT_FALSE(r.c.command_pending());
    r.bus(status_request(0));
    TEST_ASSERT_EQUAL_HEX16(WORD_NONE, reply_word(r.last_reply()));
  }
  {  // expiry is also enforced when tick() was never called in between
    CommandGate g;
    TEST_ASSERT_TRUE(g.submit(1, true, true, 0, 1000));
    TEST_ASSERT_EQUAL_HEX16(WORD_NONE, g.take(true, 1000 + CMD_EXPIRY_US + 1));
    TEST_ASSERT_TRUE(g.submit(1, true, true, 0, 1000));
    TEST_ASSERT_EQUAL_HEX16(WORD_OPEN, g.take(true, 1000 + CMD_EXPIRY_US));
    TEST_ASSERT_EQUAL_HEX16(WORD_NONE, g.take(true, 1000 + CMD_EXPIRY_US));
  }
}

static void test_gate_rejected_while_bus_not_alive() {
  Rig r;
  r.set_jumper(true);
  r.esp(esp_cmd(1));  // never saw a broadcast
  r.bus(status_request(0));
  TEST_ASSERT_EQUAL_HEX16(WORD_NONE, reply_word(r.last_reply()));

  r.bus(broadcast(0, 0x0002));
  r.advance(4000000);  // bus silent for 4 s
  r.esp(esp_cmd(1));
  r.bus(broadcast(1, 0x0002));
  r.bus(status_request(1));
  TEST_ASSERT_EQUAL_HEX16(WORD_NONE, reply_word(r.last_reply()));
}

static void test_gate_rejected_while_cmd_en_off() {
  Rig r;  // jumper open from the start
  r.bus(broadcast(0, 0x0040));
  for (int a = 0; a < 8; a++) {
    r.esp(esp_cmd((uint8_t)a));
    TEST_ASSERT_FALSE(r.c.command_pending());
    r.bus(status_request((uint8_t)a));
    TEST_ASSERT_EQUAL_HEX16(WORD_NONE, reply_word(r.last_reply()));
  }
  // jumper opened while a command is pending
  r.set_jumper(true);
  r.bus(broadcast(0, 0x0040));
  r.esp(esp_cmd(1));
  TEST_ASSERT_TRUE(r.c.command_pending());
  r.set_jumper(false);
  TEST_ASSERT_FALSE(r.c.command_pending());
  r.bus(status_request(0));
  TEST_ASSERT_EQUAL_HEX16(WORD_NONE, reply_word(r.last_reply()));
  // half a frame before the jumper opens, the rest after it closes again
  r.set_jumper(true);
  r.bus(broadcast(0, 0x0040));
  r.esp({0x55, 0x01, 0x01});
  r.jumper = false;
  r.advance(60000);
  r.jumper = true;
  r.advance(60000);
  r.esp({0x01, 0x58});
  r.bus(status_request(0));
  TEST_ASSERT_EQUAL_HEX16(WORD_NONE, reply_word(r.last_reply()));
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
  TEST_ASSERT_FALSE(feed(d, {0x55, 0x01, 0x10, 0x01, 0x67}, t, f));        // length 16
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
  r.esp({0x55, 0x7F, 0x0F, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0xF2});  // max length
  TEST_ASSERT_FALSE(r.c.command_pending());
  r.bus(status_request(0));
  TEST_ASSERT_EQUAL_HEX16(WORD_NONE, reply_word(r.last_reply()));
  r.esp(esp_cmd(1));  // decoder is still in sync
  TEST_ASSERT_TRUE(r.c.command_pending());
}

static void test_decoder_max_length_frame() {
  EspDecoder d;
  EspFrame f;
  uint64_t t = 0;
  Bytes b = {0x55, 0x07, 0x0F};
  for (int i = 0; i < 15; i++) b.push_back((uint8_t)(i + 1));
  uint8_t sum = 0;
  for (uint8_t x : b) sum = (uint8_t)(sum + x);
  b.push_back(sum);
  TEST_ASSERT_TRUE(feed(d, b, t, f));
  TEST_ASSERT_EQUAL_UINT8(15, f.len);
  TEST_ASSERT_EQUAL_UINT8(15, f.data[14]);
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

static void test_fuzz_esp_decoder() {
  std::mt19937 rng(424242);
  Rig r = live_rig(0x0040);
  EspDecoder d;
  EspFrame f;
  unsigned frames = 0, action_frames = 0;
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
      if (f.cmd == 0x01 && f.len == 1) action_frames++;
    }
    TEST_ASSERT_FALSE(r.c.command_pending());
  }
  // Random data does form checksum-valid frames now and then (8-bit sum), but
  // none of them is "55 01 01 xx chk", so no command may ever appear.
  TEST_ASSERT_EQUAL_UINT32(0, action_frames);
  printf("fuzz esp: %u checksum-valid frames, %u action frames, 0 commands\n", frames,
         action_frames);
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
  RUN_TEST(test_esp_command_vectors);
  RUN_TEST(test_gate_every_action_code);
  RUN_TEST(test_gate_soft_stop_condition);
  RUN_TEST(test_gate_delivered_once_and_newer_replaces_older);
  RUN_TEST(test_gate_expiry);
  RUN_TEST(test_gate_rejected_while_bus_not_alive);
  RUN_TEST(test_gate_rejected_while_cmd_en_off);
  RUN_TEST(test_debounce);
  RUN_TEST(test_decoder_rejects);
  RUN_TEST(test_decoder_inter_byte_timeout);
  RUN_TEST(test_decoder_other_frames_are_ignored_by_controller);
  RUN_TEST(test_decoder_max_length_frame);
  RUN_TEST(test_status_frames_to_esp);
  RUN_TEST(test_fuzz_bus_matcher);
  RUN_TEST(test_fuzz_esp_decoder);
  return UNITY_END();
}
