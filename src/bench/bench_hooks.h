// The only two touch points between the production code and the bench bridge.
// In the release build both are empty.
#pragma once
#include <stdint.h>

#include "config.h"

#if BENCH_BRIDGE
// Records the longest main loop pass; stalls core 0 when the PC asked for the
// watchdog test.
void bench_loop_hook(uint64_t now_us);
#else
static inline void bench_loop_hook(uint64_t) {}
#endif
