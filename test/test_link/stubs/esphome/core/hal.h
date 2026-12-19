#pragma once
#include <cstdint>
namespace esphome {
extern uint32_t stub_millis;
inline uint32_t millis() { return stub_millis; }
}  // namespace esphome
