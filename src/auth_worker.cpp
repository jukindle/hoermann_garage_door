// Signed commands, the slow part: core 1.
//
// Core 0 does the bus and must come round its loop in microseconds. Checking
// one signature takes a few hundred milliseconds, and good random numbers take
// milliseconds, so both are done here and handed over through two mailboxes.
// Core 0 never waits for this core: it asks, and gets "not yet".
//
// Mailbox rule: each field has exactly one writer, a payload is written before
// its flag, and the other side reads the payload only after it saw the flag.
// On the Cortex-M0+ a 32-bit store is atomic and the cores see each other's
// stores in order, so the flags need no lock.
#include <string.h>

#include "auth_keys.h"
#include "authcrypto.h"
#include "config.h"
#include "hardware/structs/rosc.h"
#include "hardware/timer.h"
#include "hw.h"

namespace {

// Keeps the compiler from moving a payload store behind its flag store.
inline void barrier() { __asm volatile("" ::: "memory"); }

struct Mailbox {
  // Nonce: written by core 1 while ready == 0, read by core 0 while ready == 1.
  volatile uint32_t nonce_ready;
  uint8_t nonce[hcp1::NONCE_LEN];
  // Job: written by core 0 while posted == done, read by core 1 while they differ.
  volatile uint32_t job_posted;  // core 0 only
  volatile uint32_t job_done;    // core 1 only
  hcp1::VerifyJob job;
  volatile uint32_t verdict;     // core 1, valid while posted == done
};
Mailbox box;

// ------------------------------------------------------------- core 1 only
authcrypto::NonceSource nonces;
bool key_ok[AUTH_KEY_COUNT ? AUTH_KEY_COUNT : 1];
#if AUTH_HAVE_BENCH_KEY
bool bench_key_ok;
#endif

// The key of a slot, or nullptr when the slot is empty or its key is not a
// point on the curve.
const uint8_t* key_for(uint8_t slot) {
  if (slot < AUTH_KEY_COUNT && key_ok[slot]) return AUTH_KEYS[slot];
#if AUTH_HAVE_BENCH_KEY
  if (slot == AUTH_BENCH_SLOT && bench_key_ok) return BENCH_KEY;
#endif
  return nullptr;
}

// Raw bits of the ring oscillator, one every ENTROPY_SAMPLE_GAP_US. They are
// not good random numbers by themselves (the data sheet says so); they only
// feed the hash pool of NonceSource.
void stir_oscillator(unsigned bits) {
  uint8_t raw[32];
  while (bits) {
    const unsigned chunk = bits > 256 ? 256 : bits;
    memset(raw, 0, sizeof raw);
    for (unsigned i = 0; i < chunk; i++) {
      const uint64_t t = now_us() + ENTROPY_SAMPLE_GAP_US;
      while (now_us() < t) {
      }
      raw[i >> 3] |= (uint8_t)((rosc_hw->randombit & 1u) << (i & 7));
    }
    const bool good = authcrypto::raw_bits_plausible(raw, chunk);
    nonces.stir(raw, (chunk + 7) / 8, good ? chunk : 0);
    // When the samples were taken is a little random too. Not credited.
    const uint64_t t = now_us();
    nonces.stir((const uint8_t*)&t, sizeof t, 0);
    bits -= chunk;
  }
}

void refill_nonce() {
  if (box.nonce_ready) return;
  stir_oscillator(ENTROPY_NONCE_BITS);
  // No credit (oscillator stuck or badly biased): no nonce, so no challenge.
  if (!nonces.next(ENTROPY_NONCE_BITS, box.nonce)) return;
  barrier();
  box.nonce_ready = 1;
}

void run_job() {
  const uint32_t seq = box.job_posted;
  if (seq == box.job_done) return;
  barrier();
  const hcp1::VerifyJob job = box.job;
  hcp1::Verdict v = hcp1::Verdict::NoKey;
  if (const uint8_t* key = key_for(job.key_slot)) {
    v = authcrypto::verify_command(key, job) ? hcp1::Verdict::Valid : hcp1::Verdict::Invalid;
  }
  box.verdict = (uint32_t)v;
  barrier();
  box.job_done = seq;
}

// ------------------------------------------------------------- core 0 only
class WorkerPort final : public hcp1::CryptoPort {
 public:
  bool take_nonce(uint8_t out[hcp1::NONCE_LEN]) override {
    if (!box.nonce_ready) return false;
    barrier();
    memcpy(out, box.nonce, hcp1::NONCE_LEN);
    barrier();
    box.nonce_ready = 0;
    return true;
  }
  bool start_verify(const hcp1::VerifyJob& job) override {
    const uint32_t seq = box.job_posted;
    if (seq != box.job_done) return false;  // still working on the one before
    box.job = job;
    barrier();
    box.job_posted = seq + 1;
    return true;
  }
  hcp1::Verdict poll_verify() override {
    if (box.job_posted != box.job_done) return hcp1::Verdict::Pending;
    barrier();
    return (hcp1::Verdict)box.verdict;
  }
};
WorkerPort port;

}  // namespace

hcp1::CryptoPort* auth_port() { return &port; }

// Read by the Arduino core at start-up: core 1 gets its own 8 kB stack instead
// of half of core 0's. The signature check needs well under 2 kB of it.
bool core1_separate_stack = true;

// One step of core 1. Start-up is spread over the first passes: check the
// keys, then collect the first random bits; until that is done no nonce is
// ready and core 0 answers "not ready". Afterwards: a signature check when a
// job waits (a few hundred ms), else a fresh nonce when the last one was taken
// (about 3 ms), else nothing.
void auth_worker_step() {
  static bool started = false;
  static unsigned boot_bits_left = ENTROPY_BOOT_BITS;
  if (!started) {
    // Bench build: leave the first second to the bridge's boot burst.
    if (BENCH_BRIDGE && now_us() < 1000000) return;
    for (unsigned i = 0; i < AUTH_KEY_COUNT; i++) {
      key_ok[i] = authcrypto::public_key_valid(AUTH_KEYS[i]);
    }
#if AUTH_HAVE_BENCH_KEY
    bench_key_ok = authcrypto::public_key_valid(BENCH_KEY);
#endif
    started = true;
    return;
  }
  if (boot_bits_left) {
    const unsigned chunk = boot_bits_left > 256 ? 256 : boot_bits_left;
    stir_oscillator(chunk);
    boot_bits_left -= chunk;
    return;
  }
  run_job();
  refill_nonce();
}

// In the bench build core 1 belongs to the bridge, which calls
// auth_worker_step() from its own loop1().
#if !BENCH_BRIDGE
// The Arduino core starts core 1 when it finds these two, by their C names.
extern "C" {
void setup1() {}
void loop1() { auth_worker_step(); }
}
#endif
