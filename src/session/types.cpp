// SPDX-License-Identifier: MPL-2.0
#include <algorithm>
#include <cstring>
#include <string>
#include <utility>

#include "snitun/access_list.hpp"
#include "snitun/error.hpp"
#include "snitun/types.hpp"

namespace snitun {

namespace {

// The volatile pointer keeps the compiler from removing the stores as dead.
void wipe(std::byte* data, std::size_t size) noexcept {
  volatile std::byte* p = data;
  while (size-- != 0) *p++ = std::byte{0};
}

class Category final : public std::error_category {
 public:
  const char* name() const noexcept override { return "snitun"; }

  std::string message(int value) const override {
    switch (static_cast<errc>(value)) {
      case errc::resolve_failed:
        return "server name could not be resolved";
      case errc::connect_failed:
        return "could not connect to the server";
      case errc::timeout:
        return "deadline passed";
      case errc::token_invalid:
        return "credentials are malformed";
      case errc::unsupported_version:
        return "protocol version is not supported";
      case errc::handshake_closed:
        return "server closed the connection during the handshake";
      case errc::connection_lost:
        return "connection to the server was lost";
      case errc::ping_timeout:
        return "server did not answer a ping in time";
      case errc::protocol_error:
        return "server violated the protocol";
      case errc::stopped:
        return "stopped locally";
      case errc::channel_overflow:
        return "channel received too much data after a pause";
      case errc::channel_output_limit:
        return "channel output queue limit reached";
      case errc::channel_refused:
        return "channel refused";
      case errc::budget_exceeded:
        return "connection memory budget reached";
      case errc::crypto_failed:
        return "crypto provider failed";
    }
    return "unknown snitun error";
  }
};

}  // namespace

const std::error_category& error_category() noexcept {
  static const Category category;
  return category;
}

Secret::Secret(std::span<const std::byte> bytes) : data_(new std::byte[bytes.size()]), size_(bytes.size()) {
  if (size_ != 0) std::memcpy(data_.get(), bytes.data(), size_);
}

Secret::Secret(Secret&& other) noexcept : data_(std::move(other.data_)), size_(std::exchange(other.size_, 0)) {}

Secret& Secret::operator=(Secret&& other) noexcept {
  if (this != &other) {
    clear();
    data_ = std::move(other.data_);
    size_ = std::exchange(other.size_, 0);
  }
  return *this;
}

Secret::~Secret() { clear(); }

void Secret::clear() noexcept {
  if (data_) wipe(data_.get(), size_);
  data_.reset();
  size_ = 0;
}

bool Address::is_unspecified() const noexcept {
  const std::size_t size = family == Family::v4 ? 4 : 16;
  return std::all_of(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(size),
                     [](std::uint8_t b) { return b == 0; });
}

bool Network::contains(const Address& candidate) const noexcept {
  if (candidate.family != address.family) return false;
  const unsigned width = address.family == Address::Family::v4 ? 32 : 128;
  if (prefix_length > width) return false;
  const unsigned whole = prefix_length / 8;
  if (std::memcmp(address.bytes.data(), candidate.bytes.data(), whole) != 0) return false;
  const unsigned rest = prefix_length % 8;
  if (rest == 0) return true;
  const auto mask = static_cast<std::uint8_t>(0xFFu << (8 - rest));
  return ((address.bytes[whole] ^ candidate.bytes[whole]) & mask) == 0;
}

bool AccessList::permits(const Address& candidate) const noexcept {
  const bool listed = std::any_of(networks.begin(), networks.end(),
                                  [&](const Network& network) { return network.contains(candidate); });
  return action == Action::allow ? listed : !listed;
}

}  // namespace snitun
