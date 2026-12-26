// SPDX-License-Identifier: MPL-2.0
// What is sent: the output queues, their blocks, and the batches.
#include "internal.hpp"

#include <array>
#include <cassert>
#include <cstring>
#include <new>
#include <utility>

namespace snitun {

namespace {
constexpr std::array<std::size_t, 4> capacities{large_block, medium_block, small_block, 0};  // by Session::Pool
}

Session::Channel* Session::accept_write(ChannelId id, std::size_t size) {
  Channel* channel = find(id);
  if (ended_ || channel == nullptr || channel->state != Channel::State::open) return nullptr;
  if (size > config_.budgets.channel_output_limit - std::min(channel->queued, config_.budgets.channel_output_limit)) {
    begin_close(id.index, errc::channel_output_limit);
    return nullptr;
  }
  return channel;
}

void Session::append(Channel& channel, Block* block) noexcept {
  if (channel.tail != nullptr) {
    channel.tail->next = block;
  } else {
    channel.head = block;
  }
  channel.tail = block;
}

void Session::enqueued(std::uint32_t index, std::size_t size) {
  Channel& channel = channels_[index];
  channel.queued += size;
  output_held_ += size;
  if (!channel.in_ready && !channel.peer_paused) {
    channel.in_ready = true;
    ready_.push(index);
  }

  if (channel.queued >= config_.budgets.channel_output_high) channel.high = true;
  if (!output_blocked_ && output_held_ >= config_.budgets.output_high) {
    output_blocked_ = true;
    sync_all_writable();
  } else {
    sync_writable(index);
  }
}

bool Session::write(ChannelId id, std::span<const std::byte> data) {
  Scope scope(*this);
  Channel* channel = accept_write(id, data.size());
  if (channel == nullptr) return false;
  if (data.empty()) return true;

  // Every block is taken before a byte is queued, so that a write for which
  // there is no memory leaves nothing behind.
  const std::size_t room = channel->tail != nullptr ? channel->tail->room() : 0;
  Block* fresh = nullptr;
  Block** link = &fresh;
  for (std::size_t rest = data.size() - std::min(data.size(), room); rest != 0;) {
    Block* block = take_block(rest > medium_block ? pool_large : rest > small_block ? pool_medium : pool_small);
    if (block == nullptr) {
      while (fresh != nullptr) recycle(std::exchange(fresh, fresh->next));
      begin_close(id.index, std::make_error_code(std::errc::not_enough_memory));
      return false;
    }
    *link = block;
    link = &block->next;
    rest -= std::min(rest, block->capacity);
  }

  const std::size_t size = data.size();
  const auto fill = [&data](Block& block) noexcept {
    const std::size_t part = std::min(block.room(), data.size());
    std::memcpy(block.space() + block.write, data.data(), part);
    block.write += part;
    data = data.subspan(part);
  };
  if (room != 0) fill(*channel->tail);
  while (fresh != nullptr) {
    Block* block = std::exchange(fresh, fresh->next);
    block->next = nullptr;
    fill(*block);
    append(*channel, block);
  }
  enqueued(id.index, size);
  return true;
}

bool Session::write_owned(ChannelId id, OwnedBuffer buffer) {
  Scope scope(*this);
  // An owned buffer ends the block before it: what is left of that block
  // stays unused, and with small pieces that is most of it. So it is counted,
  // or alternating small copies and owned pieces would hold many times the
  // budget.
  Channel* channel = find(id);
  Block* sealed = channel != nullptr ? channel->tail : nullptr;
  const std::size_t waste = sealed != nullptr ? sealed->room() : 0;
  const std::size_t cost = buffer.size + sizeof(Block) + waste;
  channel = buffer.size != 0 ? accept_write(id, cost) : accept_write(id, 0);
  if (channel == nullptr || buffer.size == 0) {
    if (buffer.release != nullptr) buffer.release(buffer.owner);
    return channel != nullptr;
  }
  Block* carrier = take_block(pool_carrier);
  if (carrier == nullptr) {
    if (buffer.release != nullptr) buffer.release(buffer.owner);
    begin_close(id.index, std::make_error_code(std::errc::not_enough_memory));
    return false;
  }
  carrier->bytes = buffer.data;
  carrier->write = buffer.size;
  carrier->release = buffer.release;
  carrier->owner = buffer.owner;
  carrier->overhead = sizeof(Block);
  if (sealed != nullptr) sealed->overhead += waste;
  append(*channel, carrier);
  enqueued(id.index, cost);
  return true;
}

// Null if there is no memory.
Session::Block* Session::take_block(Pool pool) noexcept {
  Block* block = free_blocks_[pool];
  if (block != nullptr) {
    free_blocks_[pool] = block->next;
    --free_count_[pool];
  } else {
    block = static_cast<Block*>(::operator new(sizeof(Block) + capacities[pool], std::nothrow));
    if (block == nullptr) return nullptr;
  }
  *block = Block{};
  block->capacity = capacities[pool];
  block->bytes = block->space();
  return block;
}

/// Gives an owned buffer back to its owner and keeps the block for reuse.
void Session::recycle(Block* block) noexcept {
  if (block->release != nullptr) std::exchange(block->release, nullptr)(block->owner);
  static constexpr std::array<std::size_t, pool_count> most{max_free_large, max_free_medium, max_free_small,
                                                            max_free_carriers};
  const Pool pool = block->capacity == large_block    ? pool_large
                    : block->capacity == medium_block ? pool_medium
                    : block->capacity == 0            ? pool_carrier
                                                      : pool_small;
  if (free_count_[pool] == most[pool]) {
    ::operator delete(block);
    return;
  }
  block->next = free_blocks_[pool];
  free_blocks_[pool] = block;
  ++free_count_[pool];
}

void Session::destroy(Block* block) noexcept {
  if (block->release != nullptr) block->release(block->owner);
  ::operator delete(block);
}

bool Session::random(std::byte* out, std::size_t size) {
  if (random_left_ < size) {
    if (!crypto_.random_bytes(crypto_.ctx, random_pool_.data(), random_pool_.size())) {
      fail(errc::crypto_failed);
      return false;
    }
    random_left_ = random_pool_.size();
  }
  random_left_ -= size;
  std::memcpy(out, random_pool_.data() + random_left_, size);
  return true;
}

std::byte* Session::put_header(const WireId& wire, std::uint8_t type, std::uint32_t size) {
  std::byte* header = headers_.data() + headers_used_;
  std::memcpy(header, wire.bytes.data(), wire.bytes.size());
  header[offset_type] = to_byte(type);
  header[offset_size] = to_byte(static_cast<std::uint8_t>(size >> 24));
  header[offset_size + 1] = to_byte(static_cast<std::uint8_t>(size >> 16));
  header[offset_size + 2] = to_byte(static_cast<std::uint8_t>(size >> 8));
  header[offset_size + 3] = to_byte(static_cast<std::uint8_t>(size));
  if (!random(header + offset_extra, extra_size)) return nullptr;
  headers_used_ += header_size;
  return header;
}

bool Session::wants_write() const noexcept {
  if (ended_ || in_flight_) return false;
  if (handshake_ != Handshake::done) {
    return handshake_ == Handshake::token || (handshake_ == Handshake::wait && answer_ready_);
  }
  return ping_owed_ || pong_count_ != 0 || !refusals_.empty() || !control_.empty() || !ready_.empty();
}

std::span<const ConstBuffer> Session::next_batch(TimePoint now) {
  assert(depth_ == 0);  // not from a callback
  Scope scope(*this);
  if (ended_ || in_flight_) return {};
  buffers_.clear();

  if (handshake_ != Handshake::done) {
    if (handshake_ == Handshake::token) {
      // The server takes the token from a single read, so it travels alone.
      const auto token = credentials_.token.bytes();
      buffers_.push_back({token.data(), token.size()});
      handshake_ = Handshake::token_flight;
    } else if (handshake_ == Handshake::wait && answer_ready_) {
      buffers_.push_back({answer_.data(), answer_.size()});
      handshake_ = Handshake::answer_flight;
    } else {
      return {};
    }
    in_flight_ = true;
    return buffers_;
  }

  headers_used_ = 0;

  // Keepalive first, so neither control frames nor data can starve it.
  if (ping_owed_) {
    WireId wire;
    if (!random(wire.bytes.data(), wire.bytes.size())) return {};
    std::byte* header = put_header(wire, type_ping, 0);
    if (header == nullptr) return {};
    std::memcpy(header + offset_extra, "ping", 4);
    ping_owed_ = false;
    ping_outstanding_ = true;
    ping_deadline_ = now + ping_timeout;
  }
  for (std::size_t i = 0; i < pong_count_; ++i) {
    std::byte* header = put_header(pongs_[i], type_ping, 0);
    if (header == nullptr) return {};
    std::memcpy(header + offset_extra, "pong", 4);
  }
  pong_count_ = 0;

  // Every refusal goes out at once: they are headers only, and a backlog of
  // them would be lost to the next burst.
  while (!refusals_.empty()) {
    if (put_header(refusals_.pop(), type_close, 0) == nullptr) return {};
  }
  std::size_t control = 0;
  while (control < max_batch_control && !control_.empty()) {
    const std::uint32_t index = control_.pop();
    Channel& channel = channels_[index];
    channel.in_control = false;
    if (channel.state == Channel::State::closing && channel.close_pending) {
      if (put_header(channel.wire, type_close, 0) == nullptr) return {};
      channel.close_pending = false;
      channel.close_in_flight = true;
      flight_closes_.push_back(index);
      ++control;
    } else if (channel.state == Channel::State::open && channel.pause_sent == channel.want) {
      if (put_header(channel.wire, channel.want ? type_resume : type_pause, 0) == nullptr) return {};
      channel.pause_sent = !channel.want;
      ++control;
    }
  }
  if (headers_used_ != 0) buffers_.push_back({headers_.data(), headers_used_});

  // Data: the channels take turns, one frame at a time.
  std::size_t bytes = 0;
  while (bytes < max_batch_bytes && buffers_.size() + 2 <= max_batch_buffers && !ready_.empty()) {
    const std::uint32_t index = ready_.pop();
    Channel& channel = channels_[index];
    channel.in_ready = false;
    if (channel.peer_paused || channel.head == nullptr) continue;

    Block* block = channel.head;
    const auto size = static_cast<std::uint32_t>(std::min(block->write - block->read, max_frame));
    std::byte* header = put_header(channel.wire, type_data, size);
    if (header == nullptr) return {};
    const bool finishes = block->read + size == block->write;
    const auto charge = static_cast<std::uint32_t>(size + (finishes ? block->overhead : 0));
    flight_.push_back({index, channel.generation, size, charge, block});
    channel.flight += charge;
    buffers_.push_back({header, header_size});
    buffers_.push_back({block->bytes + block->read, size});
    bytes += size;
    block->read += size;
    ++block->frames_in_flight;
    if (block->read == block->write) {
      // All of it is on its way: the write owns it now, whatever the channel does.
      channel.head = block->next;
      if (channel.head == nullptr) channel.tail = nullptr;
      block->detached = true;
    }

    if (channel.head != nullptr) {
      channel.in_ready = true;
      ready_.push(index);
    } else if (channel.state == Channel::State::flushing) {
      begin_close(index, {});  // its Close goes out with the next batch
    }
  }

  if (buffers_.empty()) return {};
  // Headers are encrypted in wire order, in one call for the whole batch.
  if (!crypto_.cipher_update(crypto_.ctx, encryptor_, headers_.data(), headers_used_)) {
    fail(errc::crypto_failed);
    return {};
  }
  in_flight_ = true;
  return buffers_;
}

void Session::batch_written(TimePoint now) {
  assert(depth_ == 0);  // not from a callback
  Scope scope(*this);
  if (!in_flight_) return;
  in_flight_ = false;
  // The write is over, so its blocks may go, also if the session has ended.
  for (const Flight& flight : flight_) {
    if (--flight.block->frames_in_flight == 0 && flight.block->detached) recycle(flight.block);
  }
  if (handshake_ == Handshake::token_flight) credentials_.token.clear();
  if (ended_) {
    flight_.clear();
    return;
  }

  if (handshake_ == Handshake::token_flight) {
    handshake_ = Handshake::wait;
    return;
  }
  if (handshake_ == Handshake::answer_flight) {
    handshake_ = Handshake::done;
    if (!established_) establish(now);
    return;
  }

  // State first, callbacks afterwards.
  for (const Flight& flight : flight_) {
    output_held_ -= flight.charge;
    stats_.bytes_sent += flight.size;
    Channel& channel = channels_[flight.index];
    if (channel.generation != flight.generation) continue;
    channel.queued -= flight.charge;
    channel.flight -= flight.charge;
    if (channel.high && channel.queued <= config_.budgets.channel_output_low) channel.high = false;
  }
  ended_channels_.clear();
  for (const std::uint32_t index : flight_closes_) {
    Channel& channel = channels_[index];
    if (channel.notify) ended_channels_.push_back({handle(index), channel.reason});
    release(index);
  }
  flight_closes_.clear();

  // Every released channel gets its on_close, also if a callback stops the
  // session: teardown no longer knows these channels.
  for (std::size_t i = 0; i < ended_channels_.size(); ++i) {
    const Ended ended = ended_channels_[i];
    events_.on_close(ended.id, ended.ec);
  }
  ended_channels_.clear();

  // A block on all output is lifted when this call returns; see settle().
  for (std::size_t i = 0; i < flight_.size() && !ended_; ++i) {
    const Flight flight = flight_[i];
    if (channels_[flight.index].generation == flight.generation) sync_writable(flight.index);
  }
  flight_.clear();
}

}  // namespace snitun
