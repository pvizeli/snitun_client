// SPDX-License-Identifier: MPL-2.0
#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

namespace snitun {

using Clock = std::chrono::steady_clock;
using TimePoint = Clock::time_point;

/// Bytes that are wiped when the object is destroyed, cleared or moved from.
/// Move-only, so a secret is never duplicated by accident.
class Secret {
 public:
  Secret() noexcept = default;
  explicit Secret(std::span<const std::byte> bytes);
  Secret(Secret&& other) noexcept;
  Secret& operator=(Secret&& other) noexcept;
  Secret(const Secret&) = delete;
  Secret& operator=(const Secret&) = delete;
  ~Secret();

  std::span<const std::byte> bytes() const noexcept { return {data_.get(), size_}; }
  std::size_t size() const noexcept { return size_; }
  bool empty() const noexcept { return size_ == 0; }
  void clear() noexcept;

 private:
  std::unique_ptr<std::byte[]> data_;
  std::size_t size_ = 0;
};

/// What the session master hands out for one tunnel. The token is opaque to the
/// client, so the caller vouches that it was issued for the `aes-cbc` cipher.
struct Credentials {
  Secret token;                   ///< Fernet token as received, at most 2048 bytes
  Secret aes_key;                 ///< 32 bytes
  Secret aes_iv;                  ///< 16 bytes
  unsigned protocol_version = 0;  ///< 0, 1 or 2
  unsigned throttling = 0;        ///< large frames per second; 0: no limit
};

/// An IPv4 or IPv6 address as the server declared it. Nothing authenticated it.
struct Address {
  enum class Family : std::uint8_t { v4, v6 };

  Family family = Family::v4;
  std::array<std::uint8_t, 16> bytes{};  ///< network order; IPv4 uses the first 4

  bool is_unspecified() const noexcept;
  friend bool operator==(const Address&, const Address&) = default;
};

/// Handle of a channel: a slot index and the generation of that slot. A call
/// with a handle whose channel is gone does nothing.
struct ChannelId {
  std::uint32_t index = 0;
  std::uint32_t generation = 0;
  friend bool operator==(const ChannelId&, const ChannelId&) = default;
};

/// Memory bounds. All values are bytes. See docs/session.md.
struct Budgets {
  std::size_t channel_output_high = 256 * 1024;       ///< producer told to stop
  std::size_t channel_output_low = 64 * 1024;         ///< producer told to go on
  std::size_t channel_output_limit = 1024 * 1024;     ///< channel closed
  std::size_t output_high = 32 * 1024 * 1024;         ///< every producer told to stop
  std::size_t output_low = 16 * 1024 * 1024;          ///< every producer told to go on
  std::size_t channel_input_limit = 4 * 1024 * 1024;  ///< after a pause (v1, v2)
  std::size_t input_limit = 32 * 1024 * 1024;         ///< over all stopped consumers
};

struct Stats {
  std::uint64_t channels_open = 0;
  std::uint64_t channels_opened = 0;
  std::uint64_t channels_refused = 0;  ///< access list, unspecified address, limit, driver
  std::uint64_t bytes_received = 0;    ///< channel payload
  std::uint64_t bytes_sent = 0;        ///< channel payload written to the transport
};

/// One piece of a gather write. Layout matches `struct iovec`.
struct ConstBuffer {
  const void* data = nullptr;
  std::size_t size = 0;
};

/// Crypto the session needs, supplied by its driver. Every function is called
/// on the session's thread. A cipher is AES-256-CBC without padding whose state
/// carries over from one `cipher_update` to the next.
struct Crypto {
  void* ctx = nullptr;
  /// Returns null on failure. `key` is 32 bytes, `iv` 16.
  void* (*cipher_new)(void* ctx, bool encrypt, const std::byte* key, const std::byte* iv) noexcept = nullptr;
  /// Transforms `size` bytes in place; `size` is a multiple of 16.
  bool (*cipher_update)(void* ctx, void* cipher, std::byte* data, std::size_t size) noexcept = nullptr;
  void (*cipher_free)(void* ctx, void* cipher) noexcept = nullptr;
  /// Writes 32 bytes to `out`.
  bool (*sha256)(void* ctx, const std::byte* data, std::size_t size, std::byte* out) noexcept = nullptr;
  bool (*random_bytes)(void* ctx, std::byte* out, std::size_t size) noexcept = nullptr;
};

}  // namespace snitun
