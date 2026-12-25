// SPDX-License-Identifier: MPL-2.0
// The channel table and what the driver may do with a channel.
#include "internal.hpp"

#include <utility>

namespace snitun {

ChannelId Session::handle(std::uint32_t index) const noexcept { return {index, channels_[index].generation}; }

Session::Channel* Session::find(ChannelId id) noexcept {
  if (id.index >= channels_.size()) return nullptr;
  Channel& channel = channels_[id.index];
  if (channel.generation != id.generation || channel.state == Channel::State::free) return nullptr;
  return &channel;
}

const Session::Channel* Session::find(ChannelId id) const noexcept { return const_cast<Session*>(this)->find(id); }

std::optional<std::uint32_t> Session::lookup(const WireId& wire) {
  // Consecutive frames mostly belong to one channel.
  if (last_valid_ && last_wire_ == wire) return last_index_;
  const auto it = by_wire_.find(wire);
  if (it == by_wire_.end()) return std::nullopt;
  last_wire_ = wire;
  last_index_ = it->second;
  last_valid_ = true;
  return it->second;
}

std::optional<Address> Session::remote_address(ChannelId id) const noexcept {
  const Channel* channel = find(id);
  if (channel == nullptr) return std::nullopt;
  return channel->remote;
}

void Session::discard_queue(Channel& channel) noexcept {
  Block* block = std::exchange(channel.head, nullptr);
  channel.tail = nullptr;
  while (block != nullptr) {
    Block* next = block->next;
    if (block->frames_in_flight != 0) {
      block->detached = true;
    } else {
      recycle(block);
    }
    block = next;
  }
  output_held_ -= channel.queued - channel.flight;
  channel.queued = channel.flight;
}

// A channel stops being open: it no longer counts as open or against the
// input budget.
void Session::leave_open(Channel& channel) noexcept {
  input_held_ -= channel.unwanted;
  channel.unwanted = 0;
  --stats_.channels_open;
}

void Session::want_control(std::uint32_t index) {
  Channel& channel = channels_[index];
  if (channel.in_control) return;
  channel.in_control = true;
  control_.push(index);
}

// Owes the peer a Close frame. The slot stays taken until that frame is
// written or the peer's own Close arrives.
void Session::begin_close(std::uint32_t index, std::error_code ec) {
  Channel& channel = channels_[index];
  if (channel.state == Channel::State::open) leave_open(channel);
  if (channel.state == Channel::State::flushing) --draining_;
  discard_queue(channel);
  channel.state = Channel::State::closing;
  channel.reason = ec;
  channel.close_pending = true;
  want_control(index);
}

// Frees the slot for reuse under a new generation. The ring flags are kept,
// because a ring may still hold this index.
void Session::release(std::uint32_t index) {
  Channel& channel = channels_[index];
  if (channel.state == Channel::State::open) leave_open(channel);
  if (channel.state == Channel::State::flushing) --draining_;
  discard_queue(channel);
  by_wire_.erase(channel.wire);
  last_valid_ = false;

  Channel fresh;
  fresh.generation = channel.generation + 1;
  fresh.in_ready = channel.in_ready;
  fresh.in_control = channel.in_control;
  channel = fresh;
  free_slots_.push_back(index);
}

void Session::sync_writable(std::uint32_t index) {
  Channel& channel = channels_[index];
  // Not before the driver accepted the channel: until then it has nowhere to
  // put the news, and a refused channel is never reported at all.
  if (channel.state != Channel::State::open || !channel.notify) return;
  const bool writable = !channel.high && !output_blocked_;
  if (writable == channel.writable) return;
  channel.writable = writable;
  events_.on_writable(handle(index), writable);
}

void Session::sync_all_writable() {
  for (std::uint32_t index = 0; index < channels_.size() && !ended_; ++index) sync_writable(index);
}

void Session::want_data(ChannelId id, bool wanted) {
  Scope scope(*this);
  Channel* channel = find(id);
  if (ended_ || channel == nullptr || channel->state != Channel::State::open || channel->want == wanted) return;
  channel->want = wanted;
  if (wanted) {
    input_held_ -= channel->unwanted;
    channel->unwanted = 0;
  }
  // The frame is built from the two states when the batch is made, so opposite
  // changes before that cancel out.
  if (version() >= 1) want_control(id.index);
}

void Session::close(ChannelId id, std::chrono::milliseconds drain, TimePoint now) {
  Scope scope(*this);
  Channel* channel = find(id);
  if (ended_ || channel == nullptr || channel->state != Channel::State::open) return;
  if (channel->head == nullptr) return begin_close(id.index, {});
  leave_open(*channel);
  channel->state = Channel::State::flushing;
  channel->drain_deadline = now + drain;
  if (draining_++ == 0 || channel->drain_deadline < drain_min_) drain_min_ = channel->drain_deadline;
}

void Session::abort(ChannelId id) {
  Scope scope(*this);
  Channel* channel = find(id);
  if (ended_ || channel == nullptr) return;
  if (channel->state != Channel::State::open && channel->state != Channel::State::flushing) return;
  begin_close(id.index, {});
}

}  // namespace snitun
