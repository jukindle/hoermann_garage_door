#pragma once
#include <cstddef>
#include <cstdint>
#include <deque>
namespace esphome {
namespace uart {
class UARTDevice {
 public:
  std::deque<uint8_t> stub_rx;  // bytes that arrived from the Pico
  std::deque<uint8_t> stub_tx;  // bytes written towards the Pico
  int available() { return (int) stub_rx.size(); }
  bool read_byte(uint8_t *b) {
    if (stub_rx.empty())
      return false;
    *b = stub_rx.front();
    stub_rx.pop_front();
    return true;
  }
  void write_array(const uint8_t *data, size_t len) { stub_tx.insert(stub_tx.end(), data, data + len); }
};
}  // namespace uart
}  // namespace esphome
