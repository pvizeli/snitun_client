// SPDX-License-Identifier: MPL-2.0
// What the parts of the session share: the wire constants, the limits that are
// not configurable, and the private types of `Session`.
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>

#include "deadline.hpp"
#include "snitun/session.hpp"

namespace snitun {

inline constexpr std::size_t header_size = 32;
inline constexpr std::size_t offset_type = 16;
inline constexpr std::size_t offset_size = 17;
inline constexpr std::size_t offset_extra = 21;
inline constexpr std::size_t extra_size = 11;

inline constexpr std::uint8_t type_new = 0x01;
inline constexpr std::uint8_t type_data = 0x02;
inline constexpr std::uint8_t type_close = 0x04;
inline constexpr std::uint8_t type_ping = 0x08;
inline constexpr std::uint8_t type_pause = 0x16;
inline constexpr std::uint8_t type_resume = 0x32;

inline constexpr std::size_t max_channels_limit = 1024 * 1024;
inline constexpr std::size_t max_token_size = 2048;
inline constexpr std::uint32_t max_inbound_payload = 4 * 1024 * 1024;
// Blocks that `write` copies into come in three sizes. A write takes the
// smallest that holds it: 16 KiB is the size of a TLS record, which is what a
// channel mostly carries, and a block of 64 KiB for each of them would hold
// four times the memory.
inline constexpr std::size_t large_block = 64 * 1024;
inline constexpr std::size_t medium_block = 16 * 1024;
inline constexpr std::size_t small_block = 4 * 1024;
// Free blocks kept per size. A block beyond that goes back to the allocator,
// which is slow when it happens for every write: the heap grows and shrinks
// through the kernel each time. 1024 small and medium blocks cover one write
// in flight on each of 1024 channels; a kept block is memory the tunnel has
// used before, at most 4 + 16 + 4 MiB.
inline constexpr std::size_t max_free_small = 1024;
inline constexpr std::size_t max_free_medium = 1024;
inline constexpr std::size_t max_free_large = 64;
inline constexpr std::size_t max_free_carriers = 1024;
inline constexpr std::size_t max_frame = 64 * 1024;
inline constexpr std::size_t max_batch_bytes = 256 * 1024;
inline constexpr std::size_t max_batch_control = 64;
inline constexpr std::size_t max_pongs = 16;
// As many as one read of 256 KiB can hold `New` frames. The ring and the
// headers for it are taken at construction: 384 KiB.
inline constexpr std::size_t max_refusals = 8192;
// One ping, the pongs, every refusal, the control frames and a header per
// data frame.
inline constexpr std::size_t max_batch_headers =
    1 + max_pongs + max_refusals + max_batch_control + Session::max_batch_buffers / 2;

inline constexpr std::chrono::seconds ping_interval{50};
inline constexpr std::chrono::seconds ping_timeout{90};

inline std::byte to_byte(std::uint8_t value) noexcept { return static_cast<std::byte>(value); }

/// Hash of a 16-byte channel ID for the channel table. The server chooses the
/// IDs, so the hash is seeded per session and uses every byte: IDs that differ
/// anywhere must not land in one bucket by construction.
std::uint64_t hash_channel_id(const std::byte* id, std::uint64_t seed) noexcept;

/// A piece of a channel's output queue. The payload either follows this
/// header (a pooled block that `write` copied into) or belongs to the caller
/// (a carrier for an `OwnedBuffer`, capacity 0).
struct Session::Block {
  Block* next;
  const std::byte* bytes;
  std::size_t read;   // sent or in flight up to here
  std::size_t write;  // filled up to here
  std::size_t capacity;
  // Memory this block holds beyond its payload, counted against the output
  // budgets like payload: the bookkeeping of a carrier, and the unused rest of
  // a pooled block that can no longer be filled because a carrier follows it.
  std::size_t overhead;
  // The driver's write reads from a block with frames in flight, so such a
  // block is never freed: it is detached from its queue and freed when the
  // batch is written.
  std::uint32_t frames_in_flight;
  bool detached;
  void (*release)(void* owner) noexcept;
  void* owner;

  std::byte* space() noexcept { return reinterpret_cast<std::byte*>(this + 1); }
  std::size_t room() const noexcept { return capacity - std::min(capacity, write); }
};

struct Session::Channel {
  enum class State : std::uint8_t {
    free,
    open,
    flushing,  // local close(): queued output still goes out
    closing,   // a Close frame is owed or being written
  };

  WireId wire{};
  Address remote{};
  std::uint32_t generation = 1;
  State state = State::free;
  bool notify = false;      // the driver accepted it, so it gets on_close
  bool want = true;         // the consumer wants data
  bool pause_sent = false;  // what the peer was last told
  bool peer_paused = false;
  bool high = false;     // above the output high-water mark
  bool writable = true;  // what the producer was last told
  bool close_pending = false;
  bool close_in_flight = false;
  bool in_ready = false;    // survives reuse of the slot: the ring entry does too
  bool in_control = false;  // same
  Block* head = nullptr;
  Block* tail = nullptr;
  // What the queue is charged with and has not yet written, including what
  // is in flight: payload plus the overhead of its blocks.
  std::size_t queued = 0;
  std::size_t flight = 0;
  std::size_t unwanted = 0;  // received since the consumer said stop
  TimePoint drain_deadline{};
  std::error_code reason;
};

class Session::Scope {
 public:
  explicit Scope(Session& session) noexcept : session_(session) { ++session_.depth_; }
  ~Scope() {
    // The depth is held while settling, so a callback made there that calls
    // into the session does not settle again.
    if (session_.depth_ == 1) session_.settle();
    --session_.depth_;
  }
  Scope(const Scope&) = delete;
  Scope& operator=(const Scope&) = delete;

 private:
  Session& session_;
};

}  // namespace snitun
