// SPDX-License-Identifier: MPL-2.0
// The server's side of the wire, written for the tests: it builds the bytes a
// server sends and decodes what the client sends.
#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <span>
#include <string_view>
#include <vector>

#include "snitun/evp_crypto.hpp"
#include "snitun/types.hpp"

namespace peer {

using Bytes = std::vector<std::byte>;
using Id = std::array<std::byte, 16>;

inline constexpr std::uint8_t type_new = 0x01;
inline constexpr std::uint8_t type_data = 0x02;
inline constexpr std::uint8_t type_close = 0x04;
inline constexpr std::uint8_t type_ping = 0x08;
inline constexpr std::uint8_t type_pause = 0x16;
inline constexpr std::uint8_t type_resume = 0x32;

inline Bytes to_bytes(std::string_view text) {
  Bytes out(text.size());
  std::memcpy(out.data(), text.data(), text.size());
  return out;
}

inline Bytes pattern(std::size_t size, unsigned seed = 1) {
  Bytes out(size);
  std::uint32_t state = seed * 2654435761u + 1;
  for (std::byte& b : out) {
    state = state * 1664525u + 1013904223u;
    b = static_cast<std::byte>(state >> 24);
  }
  return out;
}

inline Id make_id(unsigned n) {
  Id id{};
  for (std::size_t i = 0; i < id.size(); ++i) id[i] = static_cast<std::byte>((n * 131 + i * 17 + 5) & 0xFF);
  std::memcpy(id.data(), &n, sizeof n);
  return id;
}

inline void append(Bytes& out, std::span<const std::byte> more) { out.insert(out.end(), more.begin(), more.end()); }

struct Frame {
  Id id{};
  std::uint8_t type = 0;
  std::array<std::byte, 11> extra{};
  Bytes payload;
};

class Server {
 public:
  Server(std::span<const std::byte> key, std::span<const std::byte> iv, unsigned version) : version_(version) {
    const snitun::Crypto& crypto = snitun::evp_crypto();
    encryptor_ = crypto.cipher_new(nullptr, true, key.data(), iv.data());
    decryptor_ = crypto.cipher_new(nullptr, false, key.data(), iv.data());
  }
  ~Server() {
    snitun::evp_crypto().cipher_free(nullptr, encryptor_);
    snitun::evp_crypto().cipher_free(nullptr, decryptor_);
  }
  Server(const Server&) = delete;
  Server& operator=(const Server&) = delete;

  unsigned version() const { return version_; }

  /// The encrypted challenge; remembers the plain one.
  Bytes challenge() {
    challenge_ = pattern(32, 77);
    Bytes out = challenge_;
    snitun::evp_crypto().cipher_update(nullptr, encryptor_, out.data(), out.size());
    return out;
  }

  bool answer_matches(std::span<const std::byte> answer) {
    if (answer.size() != 32) return false;
    Bytes plain(answer.begin(), answer.end());
    snitun::evp_crypto().cipher_update(nullptr, decryptor_, plain.data(), plain.size());
    Bytes expected(32);
    snitun::evp_crypto().sha256(nullptr, challenge_.data(), challenge_.size(), expected.data());
    return plain == expected;
  }

  /// A frame with an explicit size field, so tests can lie about it.
  Bytes raw(const Id& id, std::uint8_t type, std::uint32_t size, std::span<const std::byte> extra,
            std::span<const std::byte> payload, bool encrypt_payload = false) {
    Bytes out(32, std::byte{0x5A});
    std::memcpy(out.data(), id.data(), id.size());
    out[16] = static_cast<std::byte>(type);
    out[17] = static_cast<std::byte>(size >> 24);
    out[18] = static_cast<std::byte>(size >> 16);
    out[19] = static_cast<std::byte>(size >> 8);
    out[20] = static_cast<std::byte>(size);
    if (!extra.empty()) std::memcpy(out.data() + 21, extra.data(), extra.size());
    snitun::evp_crypto().cipher_update(nullptr, encryptor_, out.data(), out.size());
    Bytes body(payload.begin(), payload.end());
    if (encrypt_payload) snitun::evp_crypto().cipher_update(nullptr, encryptor_, body.data(), body.size());
    append(out, body);
    return out;
  }

  Bytes open(const Id& id, const snitun::Address& address) {
    const bool v6 = address.family == snitun::Address::Family::v6;
    Bytes unit(v6 ? 32 : 16, std::byte{0x33});
    unit[0] = static_cast<std::byte>(v6 ? '6' : '4');
    std::memcpy(unit.data() + 1, address.bytes.data(), v6 ? 16 : 4);
    if (version_ >= 2) return raw(id, type_new, static_cast<std::uint32_t>(unit.size()), {}, unit, true);
    return raw(id, type_new, 0, std::span(unit).first(5), {});
  }

  Bytes open4(const Id& id, std::uint8_t a = 203, std::uint8_t b = 0, std::uint8_t c = 113, std::uint8_t d = 9) {
    snitun::Address address;
    address.bytes = {a, b, c, d};
    return open(id, address);
  }

  Bytes data(const Id& id, std::span<const std::byte> payload) {
    return raw(id, type_data, static_cast<std::uint32_t>(payload.size()), {}, payload);
  }
  Bytes close(const Id& id) { return raw(id, type_close, 0, {}, {}); }
  Bytes pause(const Id& id) { return raw(id, type_pause, 0, {}, {}); }
  Bytes resume(const Id& id) { return raw(id, type_resume, 0, {}, {}); }
  Bytes ping(const Id& id, std::string_view word = "ping") { return raw(id, type_ping, 0, to_bytes(word), {}); }

  /// Decodes frames the client wrote. Incomplete input is kept for the next call.
  void absorb(std::span<const std::byte> bytes) {
    append(pending_, bytes);
    std::size_t at = 0;
    for (;;) {
      if (!have_header_) {
        if (pending_.size() - at < 32) break;
        snitun::evp_crypto().cipher_update(nullptr, decryptor_, pending_.data() + at, 32);
        std::memcpy(current_.id.data(), pending_.data() + at, 16);
        current_.type = static_cast<std::uint8_t>(pending_[at + 16]);
        current_size_ = (static_cast<std::uint32_t>(pending_[at + 17]) << 24) |
                        (static_cast<std::uint32_t>(pending_[at + 18]) << 16) |
                        (static_cast<std::uint32_t>(pending_[at + 19]) << 8) |
                        static_cast<std::uint32_t>(pending_[at + 20]);
        std::memcpy(current_.extra.data(), pending_.data() + at + 21, 11);
        at += 32;
        have_header_ = true;
      }
      if (pending_.size() - at < current_size_) break;
      current_.payload.assign(pending_.begin() + static_cast<std::ptrdiff_t>(at),
                              pending_.begin() + static_cast<std::ptrdiff_t>(at + current_size_));
      at += current_size_;
      frames.push_back(current_);
      have_header_ = false;
    }
    pending_.erase(pending_.begin(), pending_.begin() + static_cast<std::ptrdiff_t>(at));
  }

  std::vector<Frame> frames;  ///< decoded so far; tests clear it as they go

 private:
  unsigned version_;
  void* encryptor_ = nullptr;
  void* decryptor_ = nullptr;
  Bytes challenge_;
  Bytes pending_;
  Frame current_;
  std::uint32_t current_size_ = 0;
  bool have_header_ = false;
};

}  // namespace peer
