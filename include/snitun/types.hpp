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
/// with a handle whose channel is gone does nothing. `index` is always below
/// `SessionConfig::max_channels`, so a driver may use it to index its own
/// per-channel state.
struct ChannelId {
  std::uint32_t index = 0;
  std::uint32_t generation = 0;
  friend bool operator==(const ChannelId&, const ChannelId&) = default;
};

/// Memory bounds. All values are bytes. The output values count what a queue
/// holds: the payload, the bookkeeping of each owned buffer, and the part of a
/// block that stays unused because an owned buffer follows it. See
/// docs/session.md.
struct Budgets {
  std::size_t channel_output_high = 256 * 1024;    ///< producer told to stop
  std::size_t channel_output_low = 64 * 1024;      ///< producer told to go on
  std::size_t channel_output_limit = 1024 * 1024;  ///< channel closed
  std::size_t output_high = 32 * 1024 * 1024;      ///< every producer told to stop
  std::size_t output_low = 16 * 1024 * 1024;       ///< every producer told to go on
  /// Data that may still arrive for one channel after its consumer said stop.
  /// Beyond it the channel is closed. 0 stands for the default of the protocol
  /// version: 64 MiB, and 256 MiB on version 0, which cannot tell the server to
  /// stop.
  std::size_t channel_input_limit = 0;
  /// The same, summed over all channels whose consumers said stop. Beyond it
  /// the channel with the largest share is closed, until the sum fits. 0 stands
  /// for the default: the default of `channel_input_limit` for the protocol
  /// version, or the configured `channel_input_limit` if that is larger. One
  /// channel alone may so use the whole budget, and several share it.
  std::size_t input_limit = 0;

  static constexpr std::size_t default_input_limit = 64 * 1024 * 1024;
  static constexpr std::size_t default_input_limit_v0 = 256 * 1024 * 1024;
};

/// What a session is built with. `Session::validate` says what is usable.
struct SessionConfig {
  /// Open and closing channels together; 1 to 1,048,576. The session takes its
  /// bookkeeping for all of them when it is constructed (about 200 KiB for
  /// 1024).
  std::size_t max_channels = 1024;
  Budgets budgets;
};

struct Stats {
  std::uint64_t channels_open = 0;
  std::uint64_t channels_opened = 0;
  std::uint64_t channels_refused = 0;   ///< by the session: access list, unspecified address, limit
  std::uint64_t channels_declined = 0;  ///< by the driver: `on_channel` returned false
  /// Refusals that were never sent, because more callers were refused at once
  /// than the session remembers. The server keeps such a caller until its own
  /// timeout.
  std::uint64_t refusals_dropped = 0;
  std::uint64_t bytes_received = 0;  ///< channel payload
  std::uint64_t bytes_sent = 0;      ///< channel payload written to the transport
};

/// One piece of a gather write. A driver copies these into the buffer type of
/// its transport (`iovec`, `WSABUF`, `asio::const_buffer`).
struct ConstBuffer {
  const void* data = nullptr;
  std::size_t size = 0;
};

/// Memory that the caller hands over with `Session::write_owned` instead of having
/// it copied. The session calls `release(owner)` exactly once: when the bytes
/// were written, when they are discarded (the channel or the session ended), or
/// before the call returns if it does not take them. `release` may run inside
/// any call into the session, including its destructor, and must not call back
/// into the session. A null `release` is for memory that outlives the session.
struct OwnedBuffer {
  const std::byte* data = nullptr;
  std::size_t size = 0;
  void (*release)(void* owner) noexcept = nullptr;
  void* owner = nullptr;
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
