#include "hcp1.h"

namespace hcp1 {

uint8_t crc8(const uint8_t* p, size_t n) {
  uint8_t crc = 0xF3;
  while (n--) {
    crc ^= *p++;
    for (uint8_t i = 0; i < 8; i++) {
      crc = (crc & 0x80) ? (uint8_t)((crc << 1) ^ 0x07) : (uint8_t)(crc << 1);
    }
  }
  return crc;
}

static uint8_t next_counter(uint8_t request_byte1) {
  return (uint8_t)((request_byte1 & 0xF0) + 0x10);  // wraps F -> 0
}

size_t build_scan_reply(uint8_t request_byte1, uint8_t out[5]) {
  out[0] = ADDR_MASTER;
  out[1] = (uint8_t)(next_counter(request_byte1) | 0x02);
  out[2] = UAP1_TYPE;
  out[3] = ADDR_UAP1;
  out[4] = crc8(out, 4);
  return 5;
}

size_t build_status_reply(uint8_t request_byte1, uint16_t word, uint8_t out[6]) {
  out[0] = ADDR_MASTER;
  out[1] = (uint8_t)(next_counter(request_byte1) | 0x03);
  out[2] = CMD_STATUS_RESPONSE;
  out[3] = (uint8_t)(word & 0xFF);
  out[4] = (uint8_t)(word >> 8);
  out[5] = crc8(out, 5);
  return 6;
}

size_t build_esp_status_frame(uint16_t status, uint8_t out[ESP_STATUS_FRAME_LEN]) {
  out[0] = ESP_SYNC;
  out[1] = ESP_CMD_STATUS;
  out[2] = 0x02;
  out[3] = (uint8_t)(status & 0xFF);
  out[4] = (uint8_t)(status >> 8);
  out[5] = (uint8_t)(out[0] + out[1] + out[2] + out[3] + out[4]);
  return ESP_STATUS_FRAME_LEN;
}

// ------------------------------------------------------------------ BusMatcher
BusEvent BusMatcher::push(uint8_t b) {
  w_[0] = w_[1];
  w_[1] = w_[2];
  w_[2] = w_[3];
  w_[3] = w_[4];
  w_[4] = b;
  if (fill_ < 5) fill_++;

  if (fill_ >= 5) {
    // Broadcast: 00 <c|2> lo hi crc
    if (w_[0] == ADDR_BROADCAST && (w_[1] & 0x0F) == 2 && crc8(w_, 5) == 0) {
      status_ = (uint16_t)(w_[2] | ((uint16_t)w_[3] << 8));
      return BusEvent::Broadcast;
    }
    // Bus scan: 28 <c|2> 01 80 crc
    if (w_[0] == ADDR_UAP1 && (w_[1] & 0x0F) == 2 && w_[2] == CMD_BUS_SCAN &&
        w_[3] == ADDR_MASTER && crc8(w_, 5) == 0) {
      req_byte1_ = w_[1];
      reset();
      return BusEvent::BusScan;
    }
  }
  if (fill_ >= 4) {
    // Status request: 28 <c|1> 20 crc, in the last four bytes
    if (w_[1] == ADDR_UAP1 && (w_[2] & 0x0F) == 1 && w_[3] == CMD_STATUS_REQUEST &&
        crc8(&w_[1], 4) == 0) {
      req_byte1_ = w_[2];
      reset();
      return BusEvent::StatusRequest;
    }
  }
  return BusEvent::None;
}

// ------------------------------------------------------------------ EspDecoder
bool EspDecoder::push(uint8_t b, uint64_t now_us, EspFrame& out) {
  if (pos_ != 0 && elapsed_us(now_us, last_us_) > ESP_FRAME_GAP_US) pos_ = 0;
  last_us_ = now_us;

  if (pos_ == 0) {
    if (b == ESP_SYNC) {
      sum_ = b;
      pos_ = 1;
    }
    return false;
  }
  if (pos_ == 1) {
    f_.cmd = b;
    sum_ = (uint8_t)(sum_ + b);
    pos_ = 2;
    return false;
  }
  if (pos_ == 2) {
    if (b >= 16) {
      pos_ = 0;
      return false;
    }
    f_.len = b;
    sum_ = (uint8_t)(sum_ + b);
    pos_ = 3;
    return false;
  }
  const uint8_t idx = (uint8_t)(pos_ - 3);
  if (idx < f_.len) {
    f_.data[idx] = b;
    sum_ = (uint8_t)(sum_ + b);
    pos_++;
    return false;
  }
  // checksum byte
  pos_ = 0;
  if (b != sum_) return false;
  out = f_;
  return true;
}

// ----------------------------------------------------------------- CommandGate
bool CommandGate::submit(uint8_t action, bool cmd_enabled, bool bus_alive, uint16_t door_status,
                         uint64_t now_us) {
  if (!cmd_enabled || !bus_alive) return false;
  const uint16_t movement = door_status & STATUS_MOVING_MASK;
  const bool moving = (movement == STATUS_OPENING) || (movement == STATUS_CLOSING);
  uint16_t word;
  switch (action) {
    case 0: word = WORD_EMERGENCY_STOP; break;
    case 1: word = WORD_OPEN; break;
    case 2: word = WORD_CLOSE; break;
    case 3: word = WORD_VENTING; break;
    case 4: word = WORD_LIGHT; break;
    case 5: word = WORD_IMPULSE; break;
    case 6:
      if (!moving) return false;
      word = WORD_IMPULSE;
      break;
    case 7:
      if (!moving) return false;
      word = WORD_SOFT_STOP;
      break;
    default: return false;
  }
  word_ = word;
  pending_ = true;
  set_us_ = now_us;
  return true;
}

void CommandGate::service(bool cmd_enabled, uint64_t now_us) {
  if (!pending_) return;
  if (!cmd_enabled || elapsed_us(now_us, set_us_) > CMD_EXPIRY_US) clear();
}

uint16_t CommandGate::take(bool cmd_enabled, uint64_t now_us) {
  service(cmd_enabled, now_us);
  const uint16_t w = pending_ ? word_ : WORD_NONE;
  clear();
  return w;
}

// ------------------------------------------------------------------- Debouncer
bool Debouncer::update(bool raw, uint64_t now_us) {
  if (raw == state_) {
    candidate_ = raw;
    return state_;
  }
  if (raw != candidate_) {
    candidate_ = raw;
    since_us_ = now_us;
  } else if (elapsed_us(now_us, since_us_) >= CMD_EN_DEBOUNCE_US) {
    state_ = raw;
  }
  return state_;
}

// ------------------------------------------------------------------ Controller
BusEvent Controller::on_bus_byte(uint8_t b, uint64_t rx_time_us) {
  const BusEvent ev = matcher_.push(b);
  switch (ev) {
    case BusEvent::Broadcast:
      status_ = matcher_.status();
      last_broadcast_us_ = rx_time_us;
      seen_broadcast_ = true;
      break;
    case BusEvent::BusScan:
    case BusEvent::StatusRequest:
      reply_ = ev;
      reply_byte1_ = matcher_.request_byte1();
      reply_due_us_ = rx_time_us + REPLY_DELAY_US;
      break;
    case BusEvent::None:
      break;
  }
  return ev;
}

size_t Controller::build_reply(uint64_t now_us, uint8_t out[BUS_REPLY_MAX]) {
  const BusEvent kind = reply_;
  reply_ = BusEvent::None;
  if (kind == BusEvent::None) return 0;
  // Too late: stay silent (a pending command is kept for the next poll).
  if (now_us > reply_due_us_ + REPLY_MAX_LATE_US) return 0;
  if (kind == BusEvent::BusScan) return build_scan_reply(reply_byte1_, out);
  return build_status_reply(reply_byte1_, gate_.take(cmd_en_.state(), now_us), out);
}

void Controller::on_esp_byte(uint8_t b, uint64_t now_us) {
  if (!cmd_en_.state()) {  // jumper open: discard (S1)
    esp_.reset();
    return;
  }
  EspFrame f;
  if (!esp_.push(b, now_us, f)) return;
  if (f.cmd != ESP_CMD_ACTION || f.len != 1) return;
  gate_.submit(f.data[0], cmd_en_.state(), bus_alive(now_us), status_, now_us);
}

bool Controller::poll_status_frame(uint64_t now_us, uint8_t out[ESP_STATUS_FRAME_LEN]) {
  if (!bus_alive(now_us)) {
    status_sent_ = false;  // resume at once with the next broadcast
    return false;
  }
  if (status_sent_ && status_ == status_sent_value_ &&
      elapsed_us(now_us, status_sent_us_) < ESP_STATUS_INTERVAL_US) {
    return false;
  }
  status_sent_ = true;
  status_sent_value_ = status_;
  status_sent_us_ = now_us;
  build_esp_status_frame(status_, out);
  return true;
}

void Controller::tick(bool cmd_en_raw, uint64_t now_us) {
  cmd_en_.update(cmd_en_raw, now_us);
  if (!cmd_en_.state()) esp_.reset();
  gate_.service(cmd_en_.state(), now_us);
}

}  // namespace hcp1
