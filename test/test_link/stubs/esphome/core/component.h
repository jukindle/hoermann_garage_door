// Minimal stand-in for ESPHome, just enough to compile the garagentor_pico
// component on the PC (test/test_link).
#pragma once
#include <cstddef>
#include <cstdint>
namespace esphome {
class Component {
 public:
  virtual ~Component() = default;
  virtual void setup() {}
  virtual void loop() {}
  virtual void dump_config() {}
};
}  // namespace esphome
