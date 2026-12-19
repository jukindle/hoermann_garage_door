#pragma once
#include <cstdint>
namespace esphome {
extern uint32_t stub_millis;
// The clock moves on between two calls, as the real one can. Code that reads
// the time twice in one loop() must cope with the second value being later.
inline uint32_t millis() { return stub_millis++; }
}  // namespace esphome
