// SPDX-License-Identifier: MPL-2.0
#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <system_error>
#include <vector>

#include "snitun/access_list.hpp"
#include "snitun/error.hpp"
#include "snitun/types.hpp"

namespace snitun {

struct SessionConfig {
  /// Open and closing channels together; 1 to 1,048,576. The session takes its
  /// bookkeeping for all of them when it is constructed (about 200 KiB for
  /// 1024).
  std::size_t max_channels = 1024;
  Budgets budgets;
};

/// What a session reports to its driver. Callbacks run inside the session call
/// that caused them. A callback may call `write`, `write_owned`, `want_data`,
/// `close`, `abort`, `stop`, `set_access_list` and the const functions. It must not call `feed`,
/// `next_batch`, `batch_written`, `on_time` or `transport_closed`, and it must
/// not destroy the session.
///
/// Every callback is `noexcept`: the session is in the middle of its work when
/// it calls one and an exception could not leave it in a defined state. An
/// exception that escapes an implementation ends the program
/// (`std::terminate`).
class SessionEvents {
 public:
  /// The handshake answer is on its way; channels may follow.
  virtual void on_established() noexcept = 0;
  /// The server opened a channel. Return false to refuse it. The channel is
  /// usable inside the call. Nothing is reported for it before the call has
  /// returned true, and nothing at all after a refusal.
  virtual bool on_channel(ChannelId id, const Address& remote) noexcept = 0;
  /// Payload for an open channel. `data` is valid during the call. Data is
  /// delivered also after `want_data(id, false)`: the consumer must take it.
  virtual void on_data(ChannelId id, std::span<const std::byte> data) noexcept = 0;
  /// The producer of this channel should stop (`false`) or may go on (`true`).
  virtual void on_writable(ChannelId id, bool writable) noexcept = 0;
  /// Last call for an accepted channel, exactly once. An empty code: the peer
  /// closed it, or a local `close`/`abort` completed.
  virtual void on_close(ChannelId id, std::error_code ec) noexcept = 0;
  /// Last call of the session, exactly once, after every `on_close`.
  virtual void on_end(std::error_code ec) noexcept = 0;

 protected:
  ~SessionEvents() = default;
};

/// The SniTun client protocol for one connection, without I/O.
///
/// The driver feeds received bytes, writes the batches the session produces,
/// and calls `on_time` at `next_deadline()`. After any call the driver checks
/// `wants_write()` and `next_deadline()`. The session has no notion of threads:
/// its caller serialises every call.
class Session {
 public:
  Session(const SessionConfig& config, Credentials credentials, const Crypto& crypto, SessionEvents& events);
  ~Session();
  Session(const Session&) = delete;
  Session& operator=(const Session&) = delete;

  /// Checks what can be checked without the server: token prefix and size, key
  /// and IV size, protocol version.
  static std::error_code validate(const Credentials& credentials) noexcept;
  /// `std::errc::invalid_argument` unless `max_channels` is in its range, each
  /// low-water mark is below its high-water mark, and
  /// `channel_output_high <= channel_output_limit`.
  static std::error_code validate(const SessionConfig& config) noexcept;

  /// The most buffers a batch has.
  static constexpr std::size_t max_batch_buffers = 64;

  /// Begins the handshake, which must complete by `deadline`. Fails without
  /// any callback if the credentials or the configuration are unusable.
  std::error_code start(TimePoint deadline);

  // --- transport input ---

  /// Bytes from the transport. Headers are decrypted in place, so the buffer
  /// must be writable; payload is handed on as views of it.
  void feed(std::span<std::byte> data, TimePoint now);
  /// The transport reached EOF or failed.
  void transport_closed();

  // --- transport output ---

  bool wants_write() const noexcept;
  /// The next gather write, or an empty span if there is nothing to write. The
  /// buffers stay valid until `batch_written` or until the session is
  /// destroyed. One batch is outstanding at a time and must be written whole.
  std::span<const ConstBuffer> next_batch(TimePoint now);
  void batch_written(TimePoint now);

  // --- time ---

  std::optional<TimePoint> next_deadline() const noexcept;
  void on_time(TimePoint now);

  // --- control ---

  /// Ends the session with `errc::stopped`. Queued output is discarded.
  void stop();
  bool ended() const noexcept { return ended_; }
  bool established() const noexcept { return established_; }
  /// The protocol version of the credentials: 0, 1 or 2.
  unsigned version() const noexcept { return credentials_.protocol_version; }
  /// Applies to channels opened from now on. Empty: every caller is admitted.
  /// False, and nothing changes, if the list is not valid.
  bool set_access_list(std::optional<AccessList> list);
  Stats stats() const noexcept { return stats_; }

  // --- channels ---

  /// Queues a copy of `data`, all of it or nothing. False: the channel is gone
  /// or closing. That includes a write for which there is no memory: it closes
  /// the channel with `std::errc::not_enough_memory`, and a write that does not
  /// fit below `Budgets::channel_output_limit`, which closes it with
  /// `errc::channel_output_limit`: a producer that has more than that writes it
  /// in pieces and waits for `on_writable(id, true)` in between.
  bool write(ChannelId id, std::span<const std::byte> data);
  /// Queues `buffer` without copying it and releases it as `OwnedBuffer` says.
  /// Worth it for large pieces; a small one is cheaper to copy. False as for
  /// `write`.
  bool write_owned(ChannelId id, OwnedBuffer buffer);
  /// The consumer wants (`true`) or does not want (`false`) more data. What
  /// arrives while it does not is still delivered and counts against
  /// `Budgets::channel_input_limit` and `Budgets::input_limit`.
  ///
  /// On protocol versions 1 and 2 the server is told with a `Pause` or
  /// `Resume` frame. Version 0 has neither: there the call puts nothing on the
  /// wire, the server keeps sending, and the two limits are all that bounds
  /// what the consumer has to hold.
  void want_data(ChannelId id, bool wanted);
  /// Takes no more writes, sends what is queued, then closes the channel. What
  /// is still queued after `drain` is discarded. `drain` is used as
  /// `deadline_after` says.
  void close(ChannelId id, std::chrono::milliseconds drain, TimePoint now);
  /// Discards what is queued and closes the channel.
  void abort(ChannelId id);
  std::optional<Address> remote_address(ChannelId id) const noexcept;

 private:
  struct Block;
  struct Channel;
  struct WireId {
    std::array<std::byte, 16> bytes;
    friend bool operator==(const WireId&, const WireId&) = default;
  };
  /// One Data frame of the batch being written.
  struct Flight {
    std::uint32_t index;
    std::uint32_t generation;
    std::uint32_t size;    // payload
    std::uint32_t charge;  // payload plus the overhead of a block this frame finishes
    Block* block;
  };
  enum Pool : std::size_t { pool_large, pool_medium, pool_small, pool_carrier, pool_count };
  struct Ended {
    ChannelId id;
    std::error_code ec;
  };
  /// FIFO whose capacity is set once, so that using it never allocates.
  template <typename T>
  class Ring {
   public:
    void reserve(std::size_t capacity) { items_.resize(capacity); }
    bool empty() const noexcept { return count_ == 0; }
    bool full() const noexcept { return count_ == items_.size(); }
    void push(const T& value) noexcept {
      const std::size_t at = head_ + count_;
      items_[at < items_.size() ? at : at - items_.size()] = value;
      ++count_;
    }
    T pop() noexcept {
      const T value = items_[head_];
      if (++head_ == items_.size()) head_ = 0;
      --count_;
      return value;
    }
    void clear() noexcept { head_ = count_ = 0; }

   private:
    std::vector<T> items_;
    std::size_t head_ = 0;
    std::size_t count_ = 0;
  };
  class Scope;
  enum class Input : std::uint8_t { challenge, header, address, payload };
  enum class Handshake : std::uint8_t { idle, token, token_flight, wait, answer_flight, done };

  // input
  void handle_challenge(std::byte* block);
  void handle_header(const std::byte* header, TimePoint now);
  void handle_new(const WireId& wire, const std::byte* address, std::size_t size, char family);
  void deliver(std::span<const std::byte> data);
  void open_channel(const WireId& wire, const Address& remote);
  void refuse(const WireId& wire);
  void remote_close(std::uint32_t index);
  void establish(TimePoint now);
  bool decrypt(std::byte* data, std::size_t size);

  // output
  std::byte* put_header(const WireId& wire, std::uint8_t type, std::uint32_t size);
  bool random(std::byte* out, std::size_t size);
  Block* take_block(Pool pool) noexcept;
  void recycle(Block* block) noexcept;
  static void destroy(Block* block) noexcept;
  Channel* accept_write(ChannelId id, std::size_t size);
  void append(Channel& channel, Block* block) noexcept;
  void enqueued(std::uint32_t index, std::size_t size);

  // channels
  Channel* find(ChannelId id) noexcept;
  const Channel* find(ChannelId id) const noexcept;
  std::optional<std::uint32_t> lookup(const WireId& wire) noexcept;
  std::size_t table_home(const WireId& wire) const noexcept;
  std::optional<std::uint32_t> table_find(const WireId& wire) const noexcept;
  void table_insert(const WireId& wire, std::uint32_t index) noexcept;
  void table_erase(const WireId& wire) noexcept;
  ChannelId handle(std::uint32_t index) const noexcept;
  void discard_queue(Channel& channel) noexcept;
  void leave_open(Channel& channel) noexcept;
  void shed_input();
  void begin_close(std::uint32_t index, std::error_code ec);
  void release(std::uint32_t index);
  void sync_writable(std::uint32_t index);
  void sync_all_writable();
  void want_control(std::uint32_t index);

  void fail(std::error_code ec) noexcept;
  void settle();
  void teardown();

  SessionConfig config_;
  Credentials credentials_;
  Crypto crypto_;
  SessionEvents& events_;
  std::optional<AccessList> access_;
  Stats stats_;

  // lifecycle
  std::uint32_t depth_ = 0;
  bool ended_ = false;
  bool teardown_pending_ = false;
  bool established_ = false;
  std::error_code end_code_;
  Handshake handshake_ = Handshake::idle;
  TimePoint handshake_deadline_{};
  std::array<std::byte, 32> answer_{};
  bool answer_ready_ = false;
  void* encryptor_ = nullptr;
  void* decryptor_ = nullptr;

  // input
  Input input_ = Input::challenge;
  std::array<std::byte, 32> partial_{};
  std::size_t partial_size_ = 0;
  std::size_t address_size_ = 0;
  WireId pending_wire_{};
  std::uint32_t payload_left_ = 0;
  bool payload_live_ = false;
  ChannelId payload_channel_{};
  std::size_t input_held_ = 0;

  // channels
  std::vector<Channel> channels_;
  std::vector<std::uint32_t> free_slots_;
  // Channel ID to slot: open addressing with linear probing, sized once for
  // `max_channels`, so that opening a channel never allocates. An entry is the
  // slot plus one; 0 is empty.
  std::vector<std::uint32_t> table_;
  std::uint64_t table_seed_ = 0;
  std::size_t table_used_ = 0;
  std::size_t draining_ = 0;
  TimePoint drain_min_{};
  WireId last_wire_{};
  std::uint32_t last_index_ = 0;
  bool last_valid_ = false;

  // output
  Ring<std::uint32_t> ready_;    // slots with data to send; a slot is in it at most once
  Ring<std::uint32_t> control_;  // slots that owe a Close, Pause or Resume; the same
  Ring<WireId> refusals_;        // Close frames owed to channels that were never opened
  std::array<WireId, 16> pongs_{};
  std::size_t pong_count_ = 0;
  std::size_t output_held_ = 0;
  bool output_blocked_ = false;
  bool in_flight_ = false;
  std::vector<Flight> flight_;
  std::vector<std::uint32_t> flight_closes_;
  std::vector<ConstBuffer> buffers_;
  // Scratch list of the channels whose on_close is due, used by both
  // `batch_written` and `teardown`. The two never overlap: teardown runs when
  // the outermost call returns, after `batch_written` has emptied the list.
  std::vector<Ended> ended_channels_;
  std::vector<std::byte> headers_;
  std::size_t headers_used_ = 0;
  std::array<Block*, pool_count> free_blocks_{};
  std::array<std::size_t, pool_count> free_count_{};
  std::array<std::byte, 256> random_pool_{};
  std::size_t random_left_ = 0;

  // timers
  bool ping_owed_ = false;
  bool ping_outstanding_ = false;
  TimePoint next_ping_{};
  TimePoint ping_deadline_{};
};

}  // namespace snitun
