#pragma once
#include <vector>
namespace esphome {
namespace binary_sensor {
class BinarySensor {
 public:
  bool state = false;
  std::vector<bool> history;
  void publish_state(bool s) {
    state = s;
    history.push_back(s);
  }
};
}  // namespace binary_sensor
}  // namespace esphome
