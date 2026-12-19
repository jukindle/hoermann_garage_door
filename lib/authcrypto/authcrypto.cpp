#include "authcrypto.h"

#include <string.h>

#include "uECC.h"

namespace authcrypto {

// --------------------------------------------------------------------- SHA-256
namespace {

const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

inline uint32_t rotr(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }

}  // namespace

void Sha256::reset() {
  static const uint32_t init[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
  memcpy(h_, init, sizeof h_);
  total_ = 0;
  fill_ = 0;
}

void Sha256::block(const uint8_t* p) {
  uint32_t w[64];
  for (unsigned i = 0; i < 16; i++) {
    w[i] = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16) |
           ((uint32_t)p[4 * i + 2] << 8) | (uint32_t)p[4 * i + 3];
  }
  for (unsigned i = 16; i < 64; i++) {
    const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
    const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3], e = h_[4], f = h_[5], g = h_[6], h = h_[7];
  for (unsigned i = 0; i < 64; i++) {
    const uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
    const uint32_t ch = (e & f) ^ (~e & g);
    const uint32_t t1 = h + s1 + ch + K[i] + w[i];
    const uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
    const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    const uint32_t t2 = s0 + maj;
    h = g;
    g = f;
    f = e;
    e = d + t1;
    d = c;
    c = b;
    b = a;
    a = t1 + t2;
  }
  h_[0] += a;
  h_[1] += b;
  h_[2] += c;
  h_[3] += d;
  h_[4] += e;
  h_[5] += f;
  h_[6] += g;
  h_[7] += h;
}

void Sha256::update(const uint8_t* data, size_t n) {
  total_ += n;
  while (n) {
    if (fill_ == 0 && n >= 64) {
      block(data);
      data += 64;
      n -= 64;
      continue;
    }
    size_t take = 64u - fill_;
    if (take > n) take = n;
    memcpy(buf_ + fill_, data, take);
    fill_ = (uint8_t)(fill_ + take);
    data += take;
    n -= take;
    if (fill_ == 64) {
      block(buf_);
      fill_ = 0;
    }
  }
}

void Sha256::finish(uint8_t out[SHA256_LEN]) {
  const uint64_t bits = total_ * 8;
  buf_[fill_++] = 0x80;
  if (fill_ > 56) {
    memset(buf_ + fill_, 0, 64u - fill_);
    block(buf_);
    fill_ = 0;
  }
  memset(buf_ + fill_, 0, 56u - fill_);
  for (unsigned i = 0; i < 8; i++) buf_[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
  block(buf_);
  for (unsigned i = 0; i < 8; i++) {
    out[4 * i] = (uint8_t)(h_[i] >> 24);
    out[4 * i + 1] = (uint8_t)(h_[i] >> 16);
    out[4 * i + 2] = (uint8_t)(h_[i] >> 8);
    out[4 * i + 3] = (uint8_t)h_[i];
  }
}

void sha256(const uint8_t* data, size_t n, uint8_t out[SHA256_LEN]) {
  Sha256 s;
  s.update(data, n);
  s.finish(out);
}

// ------------------------------------------------------------ command signature
void build_signed_message(const uint8_t nonce[hcp1::NONCE_LEN], uint8_t command, uint8_t key_slot,
                          uint8_t out[hcp1::SIGNED_MSG_LEN]) {
  memcpy(out, hcp1::SIGNED_MSG_TAG, hcp1::SIGNED_MSG_TAG_LEN);
  memcpy(out + hcp1::SIGNED_MSG_TAG_LEN, nonce, hcp1::NONCE_LEN);
  out[hcp1::SIGNED_MSG_TAG_LEN + hcp1::NONCE_LEN] = command;
  out[hcp1::SIGNED_MSG_TAG_LEN + hcp1::NONCE_LEN + 1] = key_slot;
}

bool public_key_valid(const uint8_t key[hcp1::PUBKEY_LEN]) {
  uint8_t any = 0;
  for (size_t i = 0; i < hcp1::PUBKEY_LEN; i++) any |= key[i];
  if (!any) return false;
  return uECC_valid_public_key(key, uECC_secp256r1()) == 1;
}

bool verify_command(const uint8_t key[hcp1::PUBKEY_LEN], const hcp1::VerifyJob& job) {
  uint8_t msg[hcp1::SIGNED_MSG_LEN];
  uint8_t hash[SHA256_LEN];
  build_signed_message(job.nonce, job.command, job.key_slot, msg);
  sha256(msg, sizeof msg, hash);
  return uECC_verify(key, hash, sizeof hash, job.sig, uECC_secp256r1()) == 1;
}

// ----------------------------------------------------------------- NonceSource
NonceSource::NonceSource() : counter_(0), credit_(0) { memset(pool_, 0, sizeof pool_); }

void NonceSource::stir(const uint8_t* data, size_t n, unsigned credit_bits) {
  static const uint8_t tag = 'S';
  Sha256 s;
  s.update(&tag, 1);
  s.update(pool_, sizeof pool_);
  s.update(data, n);
  s.finish(pool_);
  const unsigned sum = credit_ + credit_bits;
  credit_ = sum < credit_ ? ~0u : sum;  // saturate
}

bool NonceSource::next(unsigned need_bits, uint8_t out[hcp1::NONCE_LEN]) {
  if (credit_ < need_bits) return false;
  credit_ = 0;
  counter_++;
  uint8_t ctr[8];
  for (unsigned i = 0; i < 8; i++) ctr[i] = (uint8_t)(counter_ >> (8 * i));

  // The nonce and the next pool are two different hashes of the old pool: the
  // nonce (which the whole world sees) says nothing about the pool.
  uint8_t digest[SHA256_LEN];
  static const uint8_t tag_out = 'N';
  Sha256 s;
  s.update(&tag_out, 1);
  s.update(pool_, sizeof pool_);
  s.update(ctr, sizeof ctr);
  s.finish(digest);
  memcpy(out, digest, hcp1::NONCE_LEN);

  static const uint8_t tag_next = 'P';
  s.reset();
  s.update(&tag_next, 1);
  s.update(pool_, sizeof pool_);
  s.update(ctr, sizeof ctr);
  s.finish(pool_);
  return true;
}

bool raw_bits_plausible(const uint8_t* data, unsigned bits) {
  if (bits < 64) return false;
  unsigned ones = 0, flips = 0;
  unsigned prev = data[0] & 1u;
  for (unsigned i = 0; i < bits; i++) {
    const unsigned b = (data[i >> 3] >> (i & 7)) & 1u;
    ones += b;
    if (i && b != prev) flips++;
    prev = b;
  }
  // A fair source gives about bits/2 of each. Accept a quarter to three quarters.
  return ones * 4 >= bits && ones * 4 <= bits * 3 && flips * 4 >= bits && flips * 4 <= bits * 3;
}

}  // namespace authcrypto
