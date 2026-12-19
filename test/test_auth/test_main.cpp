// Host tests for lib/authcrypto. Run with: pio test -e native
//
// vectors.h comes from Python (hashlib and OpenSSL), so SHA-256 and the
// signature check are compared with an independent implementation.
#include <unity.h>

#include <cstdio>
#include <cstring>
#include <random>
#include <set>
#include <string>
#include <vector>

#include "authcrypto.h"
#include "uECC.h"
#include "vectors.h"

using namespace authcrypto;
using hcp1::NONCE_LEN;
using hcp1::VerifyJob;

void setUp() {}
void tearDown() {}

static std::string hex(const uint8_t* p, size_t n) {
  std::string s;
  char b[3];
  for (size_t i = 0; i < n; i++) {
    snprintf(b, sizeof b, "%02x", p[i]);
    s += b;
  }
  return s;
}

// --------------------------------------------------------------------- SHA-256
static void test_sha256_fips_examples() {
  uint8_t d[32];
  sha256((const uint8_t*)"", 0, d);
  TEST_ASSERT_EQUAL_STRING("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                           hex(d, 32).c_str());
  sha256((const uint8_t*)"abc", 3, d);
  TEST_ASSERT_EQUAL_STRING("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                           hex(d, 32).c_str());
  const char* two = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
  sha256((const uint8_t*)two, strlen(two), d);
  TEST_ASSERT_EQUAL_STRING("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
                           hex(d, 32).c_str());
  Sha256 s;  // one million times "a", in uneven pieces
  std::vector<uint8_t> a(1000000, 'a');
  size_t pos = 0, step = 1;
  while (pos < a.size()) {
    const size_t n = std::min(step, a.size() - pos);
    s.update(a.data() + pos, n);
    pos += n;
    step = step * 3 % 211 + 1;
  }
  s.finish(d);
  TEST_ASSERT_EQUAL_STRING("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
                           hex(d, 32).c_str());
}

static void test_sha256_against_python() {
  for (const ShaVector& v : SHA_VECTORS) {
    std::vector<uint8_t> msg(v.len);
    for (size_t i = 0; i < v.len; i++) msg[i] = (uint8_t)(i * 7 + 3);
    uint8_t d[32];
    sha256(msg.data(), msg.size(), d);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(v.digest, d, 32);
    // every split into two updates gives the same digest
    for (size_t cut = 0; cut <= v.len && v.len <= 130; cut++) {
      Sha256 s;
      s.update(msg.data(), cut);
      s.update(msg.data() + cut, v.len - cut);
      s.finish(d);
      TEST_ASSERT_EQUAL_HEX8_ARRAY(v.digest, d, 32);
    }
  }
}

// ----------------------------------------------------------- command signature
static VerifyJob job_of(const SigVector& v, const uint8_t* sig) {
  VerifyJob j;
  memcpy(j.nonce, v.nonce, NONCE_LEN);
  j.command = v.command;
  j.key_slot = v.key_slot;
  memcpy(j.sig, sig, 64);
  return j;
}

static void test_signed_message_layout() {
  for (const SigVector& v : SIG_VECTORS) {
    uint8_t msg[hcp1::SIGNED_MSG_LEN];
    build_signed_message(v.nonce, v.command, v.key_slot, msg);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(v.msg, msg, sizeof msg);
  }
  uint8_t nonce[16], msg[34];
  for (int i = 0; i < 16; i++) nonce[i] = (uint8_t)(0xA0 + i);
  build_signed_message(nonce, 2, 1, msg);
  TEST_ASSERT_EQUAL_STRING("47415241 47454e54 4f522d43 4d442d31 a0a1a2a3 a4a5a6a7 a8a9aaab acadaeaf 0201",
                           (hex(msg, 4) + " " + hex(msg + 4, 4) + " " + hex(msg + 8, 4) + " " +
                            hex(msg + 12, 4) + " " + hex(msg + 16, 4) + " " + hex(msg + 20, 4) + " " +
                            hex(msg + 24, 4) + " " + hex(msg + 28, 4) + " " + hex(msg + 32, 2))
                               .c_str());
}

static void test_verify_signatures_made_by_openssl() {
  for (const SigVector& v : SIG_VECTORS) {
    TEST_ASSERT_TRUE(verify_command(VEC_PUB[v.key_slot], job_of(v, v.sig)));
    // ECDSA has two valid signatures per (r, message). Both are accepted; a
    // challenge is good for one command either way.
    TEST_ASSERT_TRUE(verify_command(VEC_PUB[v.key_slot], job_of(v, v.sig_high_s)));
    // the other phone's key
    TEST_ASSERT_FALSE(verify_command(VEC_PUB[1 - v.key_slot], job_of(v, v.sig)));
    // another command, slot or nonce
    VerifyJob j = job_of(v, v.sig);
    j.command ^= 3;
    TEST_ASSERT_FALSE(verify_command(VEC_PUB[v.key_slot], j));
    j = job_of(v, v.sig);
    j.key_slot ^= 1;
    TEST_ASSERT_FALSE(verify_command(VEC_PUB[v.key_slot], j));
    for (size_t bit = 0; bit < NONCE_LEN * 8; bit++) {
      j = job_of(v, v.sig);
      j.nonce[bit / 8] ^= (uint8_t)(1u << (bit % 8));
      TEST_ASSERT_FALSE(verify_command(VEC_PUB[v.key_slot], j));
    }
  }
}

static void test_verify_rejects_every_single_bit_flip() {
  const SigVector& v = SIG_VECTORS[0];
  for (size_t bit = 0; bit < 512; bit++) {
    uint8_t sig[64];
    memcpy(sig, v.sig, 64);
    sig[bit / 8] ^= (uint8_t)(1u << (bit % 8));
    TEST_ASSERT_FALSE(verify_command(VEC_PUB[0], job_of(v, sig)));
  }
  for (size_t bit = 0; bit < 512; bit++) {
    uint8_t key[64];
    memcpy(key, VEC_PUB[0], 64);
    key[bit / 8] ^= (uint8_t)(1u << (bit % 8));
    // such a key is not on the curve and would be refused at start-up; even
    // if it were used, the signature does not verify
    TEST_ASSERT_FALSE(public_key_valid(key));
    TEST_ASSERT_FALSE(verify_command(key, job_of(v, v.sig)));
  }
}

static void test_verify_degenerate_signatures() {
  const SigVector& v = SIG_VECTORS[0];
  // group order n of P-256
  const uint8_t n[32] = {0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF,
                         0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17,
                         0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51};
  uint8_t sig[64];
  memset(sig, 0, 64);
  TEST_ASSERT_FALSE(verify_command(VEC_PUB[0], job_of(v, sig)));  // r = s = 0
  memset(sig, 0xFF, 64);
  TEST_ASSERT_FALSE(verify_command(VEC_PUB[0], job_of(v, sig)));
  memcpy(sig, v.sig, 64);
  memset(sig, 0, 32);  // r = 0
  TEST_ASSERT_FALSE(verify_command(VEC_PUB[0], job_of(v, sig)));
  memcpy(sig, v.sig, 64);
  memset(sig + 32, 0, 32);  // s = 0
  TEST_ASSERT_FALSE(verify_command(VEC_PUB[0], job_of(v, sig)));
  memcpy(sig, v.sig, 64);
  memcpy(sig, n, 32);  // r = n
  TEST_ASSERT_FALSE(verify_command(VEC_PUB[0], job_of(v, sig)));
  memcpy(sig, v.sig, 64);
  memcpy(sig + 32, n, 32);  // s = n
  TEST_ASSERT_FALSE(verify_command(VEC_PUB[0], job_of(v, sig)));
  // r and s swapped
  memcpy(sig, v.sig + 32, 32);
  memcpy(sig + 32, v.sig, 32);
  TEST_ASSERT_FALSE(verify_command(VEC_PUB[0], job_of(v, sig)));
}

static void test_public_key_valid() {
  TEST_ASSERT_TRUE(public_key_valid(VEC_PUB[0]));
  TEST_ASSERT_TRUE(public_key_valid(VEC_PUB[1]));
  uint8_t key[64];
  memset(key, 0, 64);
  TEST_ASSERT_FALSE(public_key_valid(key));  // empty slot
  memset(key, 0xFF, 64);
  TEST_ASSERT_FALSE(public_key_valid(key));
  memcpy(key, VEC_PUB[0], 64);
  memcpy(key + 32, VEC_PUB[1] + 32, 32);  // X of one key, Y of the other
  TEST_ASSERT_FALSE(public_key_valid(key));
}

// micro-ecc signs, micro-ecc verifies: random keys, nonces and commands.
static void test_sign_verify_round_trip() {
  std::mt19937 rng(5);
  for (int i = 0; i < 200; i++) {
    uint8_t pub[64], priv[32], msg[hcp1::SIGNED_MSG_LEN], hash[32];
    TEST_ASSERT_EQUAL(1, uECC_make_key(pub, priv, uECC_secp256r1()));
    TEST_ASSERT_TRUE(public_key_valid(pub));
    VerifyJob j;
    for (auto& b : j.nonce) b = (uint8_t)rng();
    j.command = (uint8_t)rng();
    j.key_slot = (uint8_t)rng();
    build_signed_message(j.nonce, j.command, j.key_slot, msg);
    sha256(msg, sizeof msg, hash);
    TEST_ASSERT_EQUAL(1, uECC_sign(priv, hash, sizeof hash, j.sig, uECC_secp256r1()));
    TEST_ASSERT_TRUE(verify_command(pub, j));
    j.sig[rng() % 64] ^= (uint8_t)(1u << (rng() % 8));
    TEST_ASSERT_FALSE(verify_command(pub, j));
  }
}

// ----------------------------------------------------------------- NonceSource
static void test_nonce_needs_credit() {
  NonceSource n;
  uint8_t out[NONCE_LEN], raw[32];
  memset(out, 0x5A, sizeof out);
  TEST_ASSERT_FALSE(n.next(256, out));
  for (uint8_t b : out) TEST_ASSERT_EQUAL_HEX8(0x5A, b);  // untouched
  memset(raw, 0x11, sizeof raw);
  n.stir(raw, sizeof raw, 0);  // uncredited input does not count
  TEST_ASSERT_FALSE(n.next(256, out));
  n.stir(raw, sizeof raw, 255);
  TEST_ASSERT_FALSE(n.next(256, out));
  n.stir(raw, sizeof raw, 1);
  TEST_ASSERT_TRUE(n.next(256, out));
  TEST_ASSERT_EQUAL_UINT32(0, n.credit());
  TEST_ASSERT_FALSE(n.next(256, out));  // credit is used up by a nonce
  n.stir(raw, sizeof raw, ~0u);
  n.stir(raw, sizeof raw, 100);  // saturates, no wrap to a small number
  TEST_ASSERT_TRUE(n.credit() >= 256);
}

static void test_nonce_depends_on_all_input_and_never_repeats() {
  uint8_t raw[32], a[NONCE_LEN], b[NONCE_LEN];
  memset(raw, 0x22, sizeof raw);
  // same input, same nonces (it is a deterministic function of the input)
  NonceSource x, y;
  x.stir(raw, sizeof raw, 256);
  y.stir(raw, sizeof raw, 256);
  TEST_ASSERT_TRUE(x.next(256, a) && y.next(256, b));
  TEST_ASSERT_EQUAL_HEX8_ARRAY(a, b, NONCE_LEN);
  // one bit of difference long ago changes everything after it
  NonceSource p, q;
  p.stir(raw, sizeof raw, 256);
  raw[7] ^= 1;
  q.stir(raw, sizeof raw, 256);
  raw[7] ^= 1;
  for (int i = 0; i < 5; i++) {
    TEST_ASSERT_TRUE(p.next(256, a) && q.next(256, b));
    TEST_ASSERT_TRUE(memcmp(a, b, NONCE_LEN) != 0);
    p.stir(raw, sizeof raw, 256);
    q.stir(raw, sizeof raw, 256);
  }
  // identical input again and again (a stuck source that still passed the
  // health check): the nonces still never repeat
  NonceSource n;
  std::set<std::string> seen;
  unsigned ones = 0;
  for (int i = 0; i < 20000; i++) {
    n.stir(raw, sizeof raw, 256);
    TEST_ASSERT_TRUE(n.next(256, a));
    TEST_ASSERT_TRUE(seen.insert(hex(a, NONCE_LEN)).second);
    for (uint8_t v : a) ones += (unsigned)__builtin_popcount(v);
  }
  // and look random: about half of the 2.56 million bits are ones
  TEST_ASSERT_TRUE(ones > 1270000 && ones < 1290000);
}

static void test_raw_bits_health_check() {
  uint8_t raw[32];
  memset(raw, 0x00, sizeof raw);
  TEST_ASSERT_FALSE(raw_bits_plausible(raw, 256));  // stuck low
  memset(raw, 0xFF, sizeof raw);
  TEST_ASSERT_FALSE(raw_bits_plausible(raw, 256));  // stuck high
  memset(raw, 0x55, sizeof raw);
  TEST_ASSERT_FALSE(raw_bits_plausible(raw, 256));  // a clock, not noise
  memset(raw, 0x01, sizeof raw);
  TEST_ASSERT_FALSE(raw_bits_plausible(raw, 256));  // one bit in eight
  memset(raw, 0x0F, sizeof raw);
  TEST_ASSERT_FALSE(raw_bits_plausible(raw, 256));  // balanced but slow
  TEST_ASSERT_FALSE(raw_bits_plausible(raw, 32));   // too short to judge
  std::mt19937 rng(9);
  int pass = 0;
  for (int i = 0; i < 10000; i++) {
    for (auto& b : raw) b = (uint8_t)rng();
    pass += raw_bits_plausible(raw, 256);
  }
  TEST_ASSERT_EQUAL(10000, pass);  // fair bits are never refused
  // a source with 60 % ones still passes, one with 85 % does not
  int pass60 = 0, pass85 = 0;
  for (int i = 0; i < 1000; i++) {
    memset(raw, 0, sizeof raw);
    for (int k = 0; k < 256; k++) raw[k / 8] |= (uint8_t)((rng() % 100 < 60) << (k % 8));
    pass60 += raw_bits_plausible(raw, 256);
    memset(raw, 0, sizeof raw);
    for (int k = 0; k < 256; k++) raw[k / 8] |= (uint8_t)((rng() % 100 < 85) << (k % 8));
    pass85 += raw_bits_plausible(raw, 256);
  }
  TEST_ASSERT_TRUE(pass60 > 990);
  TEST_ASSERT_TRUE(pass85 < 10);
}

int main(int, char**) {
  UNITY_BEGIN();
  RUN_TEST(test_sha256_fips_examples);
  RUN_TEST(test_sha256_against_python);
  RUN_TEST(test_signed_message_layout);
  RUN_TEST(test_verify_signatures_made_by_openssl);
  RUN_TEST(test_verify_rejects_every_single_bit_flip);
  RUN_TEST(test_verify_degenerate_signatures);
  RUN_TEST(test_public_key_valid);
  RUN_TEST(test_sign_verify_round_trip);
  RUN_TEST(test_nonce_needs_credit);
  RUN_TEST(test_nonce_depends_on_all_input_and_never_repeats);
  RUN_TEST(test_raw_bits_health_check);
  return UNITY_END();
}
