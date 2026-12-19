// Public keys of the phones that may move the door.
//
// include/authorized_keys.h is written by tools/keys.py and is not in git.
// Without it the table is empty and every signed command is answered with
// "unknown key": the firmware is then read-only.
#pragma once
#include <stdint.h>

#if __has_include("authorized_keys.h")
#include "authorized_keys.h"
#else
constexpr unsigned AUTH_KEY_COUNT = 0;
static const uint8_t AUTH_KEYS[1][64] = {{0}};
#endif

// Bench build only: one more key in slot 200, made on the developer's PC by
// "tools/bench.py --make-key" (include/bench_key.h, not in git). The bench
// tool signs its test commands with it. The release build never contains it.
constexpr uint8_t AUTH_BENCH_SLOT = 200;
#if BENCH_BRIDGE && __has_include("bench_key.h")
#include "bench_key.h"
#define AUTH_HAVE_BENCH_KEY 1
#else
#define AUTH_HAVE_BENCH_KEY 0
#endif
