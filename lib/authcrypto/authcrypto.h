// Cryptography for signed commands. No hardware headers, no globals, no heap:
// the same code runs on core 1 of the Pico and in the host tests.
//
//   - SHA-256 (FIPS 180-4)
//   - check of a command signature: ECDSA on NIST P-256 (micro-ecc)
//   - NonceSource: turns raw, imperfect random bits into challenge nonces
#pragma once
#include <stddef.h>
#include <stdint.h>

#include "hcp1.h"

namespace authcrypto {

constexpr size_t SHA256_LEN = 32;

class Sha256 {
 public:
  Sha256() { reset(); }
  void reset();
  void update(const uint8_t* data, size_t n);
  void finish(uint8_t out[SHA256_LEN]);  // the object must be reset() before reuse

 private:
  void block(const uint8_t* p);
  uint32_t h_[8];
  uint64_t total_;
  uint8_t buf_[64];
  uint8_t fill_;
};

void sha256(const uint8_t* data, size_t n, uint8_t out[SHA256_LEN]);

// The bytes a phone signs for one command (see hcp1.h).
void build_signed_message(const uint8_t nonce[hcp1::NONCE_LEN], uint8_t command, uint8_t key_slot,
                          uint8_t out[hcp1::SIGNED_MSG_LEN]);

// True when the 64 bytes are a point on P-256 (and not all zero = empty slot).
bool public_key_valid(const uint8_t key[hcp1::PUBKEY_LEN]);

// True when job.sig is a valid signature by "key" over the message built from
// job.nonce, job.command and job.key_slot. The key must be public_key_valid().
bool verify_command(const uint8_t key[hcp1::PUBKEY_LEN], const hcp1::VerifyJob& job);

// Nonces for challenges. The pool is a hash chain over everything ever
// stirred in, so the quality of a nonce is that of all input so far, not of
// the last sample. A nonce is only handed out after enough credited bits; the
// caller credits raw input that passed its health check.
class NonceSource {
 public:
  NonceSource();
  // Mixes data into the pool. "credit_bits" = raw random bits it is trusted for.
  void stir(const uint8_t* data, size_t n, unsigned credit_bits);
  // False (and no output) until "need_bits" were credited since the last nonce.
  bool next(unsigned need_bits, uint8_t out[hcp1::NONCE_LEN]);
  unsigned credit() const { return credit_; }

 private:
  uint8_t pool_[SHA256_LEN];
  uint64_t counter_;
  unsigned credit_;
};

// Health check for a block of raw oscillator bits (bit-packed, "bits" long):
// a stuck or strongly biased source fails. Wide limits: this catches a dead
// source, it does not measure randomness.
bool raw_bits_plausible(const uint8_t* data, unsigned bits);

}  // namespace authcrypto
