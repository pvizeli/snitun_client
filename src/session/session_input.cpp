// SPDX-License-Identifier: MPL-2.0
// What arrives: the challenge, frame headers and payload.
#include "internal.hpp"

#include <cassert>
#include <cstring>

namespace snitun {

bool Session::decrypt(std::byte* data, std::size_t size) {
  if (crypto_.cipher_update(crypto_.ctx, decryptor_, data, size)) return true;
  fail(errc::crypto_failed);
  return false;
}

void Session::feed(std::span<std::byte> data, TimePoint now) {
  assert(depth_ == 0);  // not from a callback
  // Before start() there are no ciphers, and nothing can have been received.
  if (handshake_ == Handshake::idle) return;
  Scope scope(*this);
  std::byte* p = data.data();
  std::byte* const end = p + data.size();
  while (p != end && !ended_) {
    if (input_ == Input::payload) {
      const std::size_t size = std::min<std::size_t>(payload_left_, static_cast<std::size_t>(end - p));
      if (payload_live_) deliver({p, size});
      p += size;
      payload_left_ -= static_cast<std::uint32_t>(size);
      if (payload_left_ == 0) input_ = Input::header;
      continue;
    }

    // A fixed-size unit: the challenge, a header, or the address of a v2 New.
    const std::size_t need = input_ == Input::address ? address_size_ : header_size;
    std::byte* unit;
    if (partial_size_ == 0 && static_cast<std::size_t>(end - p) >= need) {
      unit = p;
      p += need;
    } else {
      const std::size_t size = std::min(need - partial_size_, static_cast<std::size_t>(end - p));
      std::memcpy(partial_.data() + partial_size_, p, size);
      partial_size_ += size;
      p += size;
      if (partial_size_ < need) break;
      unit = partial_.data();
      partial_size_ = 0;
    }

    if (input_ == Input::challenge) {
      handle_challenge(unit);
      continue;
    }
    if (!established_) {
      // The server starts its multiplexer only after it has read the answer.
      if (handshake_ != Handshake::answer_flight) {
        fail(errc::protocol_error);
        break;
      }
      establish(now);
      if (ended_) break;
    }
    if (!decrypt(unit, need)) break;
    if (input_ == Input::header) {
      handle_header(unit, now);
    } else {
      input_ = Input::header;
      handle_new(pending_wire_, unit + 1, need, static_cast<char>(unit[0]));
    }
  }
}

void Session::handle_challenge(std::byte* block) {
  if (!decrypt(block, header_size)) return;
  if (!crypto_.sha256(crypto_.ctx, block, header_size, answer_.data()) ||
      !crypto_.cipher_update(crypto_.ctx, encryptor_, answer_.data(), answer_.size())) {
    fail(errc::crypto_failed);
    return;
  }
  answer_ready_ = true;
  input_ = Input::header;
}

void Session::handle_header(const std::byte* header, TimePoint now) {
  WireId wire;
  std::memcpy(wire.bytes.data(), header, wire.bytes.size());
  const auto type = static_cast<std::uint8_t>(header[offset_type]);
  const std::uint32_t size = (static_cast<std::uint32_t>(header[offset_size]) << 24) |
                             (static_cast<std::uint32_t>(header[offset_size + 1]) << 16) |
                             (static_cast<std::uint32_t>(header[offset_size + 2]) << 8) |
                             static_cast<std::uint32_t>(header[offset_size + 3]);
  const std::byte* extra = header + offset_extra;

  switch (type) {
    case type_data: {
      if (size == 0 || size > max_inbound_payload) return fail(errc::protocol_error);
      const auto index = lookup(wire);
      payload_live_ = index && channels_[*index].state == Channel::State::open;
      if (payload_live_) payload_channel_ = handle(*index);
      payload_left_ = size;
      input_ = Input::payload;
      return;
    }
    case type_new: {
      if (version() >= 2) {
        // The address follows as its own encrypted unit of one or two blocks.
        if (size != 16 && size != 32) return fail(errc::protocol_error);
        pending_wire_ = wire;
        address_size_ = size;
        input_ = Input::address;
        return;
      }
      if (size != 0) return fail(errc::protocol_error);
      return handle_new(wire, extra + 1, 16, static_cast<char>(extra[0]));
    }
    case type_close: {
      if (size != 0) return fail(errc::protocol_error);
      if (const auto index = lookup(wire)) remote_close(*index);
      return;
    }
    case type_ping: {
      if (size != 0) return fail(errc::protocol_error);
      if (std::memcmp(extra, "pong", 4) == 0) {
        if (ping_outstanding_) {
          ping_outstanding_ = false;
          next_ping_ = now + ping_interval;
        }
        return;
      }
      // Whatever else the frame carries, it is a ping and gets its pong.
      if (pong_count_ == max_pongs) return fail(errc::protocol_error);
      pongs_[pong_count_++] = wire;
      return;
    }
    case type_pause:
    case type_resume: {
      if (size != 0) return fail(errc::protocol_error);
      if (version() == 0) return;
      const auto index = lookup(wire);
      if (!index) return;
      Channel& channel = channels_[*index];
      if (channel.state != Channel::State::open && channel.state != Channel::State::flushing) return;
      channel.peer_paused = type == type_pause;
      if (!channel.peer_paused && channel.head != nullptr && !channel.in_ready) {
        channel.in_ready = true;
        ready_.push(*index);
      }
      return;
    }
    default:
      return fail(errc::protocol_error);
  }
}

void Session::handle_new(const WireId& wire, const std::byte* address, std::size_t size, char family) {
  Address remote;
  if (family == '4' && size == 16) {
    remote.family = Address::Family::v4;
    std::memcpy(remote.bytes.data(), address, 4);
  } else if (family == '6' && size == 32) {
    remote.family = Address::Family::v6;
    std::memcpy(remote.bytes.data(), address, 16);
  } else {
    return fail(errc::protocol_error);
  }
  open_channel(wire, remote);
}

void Session::refuse(const WireId& wire) {
  ++stats_.channels_refused;
  // Whoever can reach the server can cause refusals, so they must never cost
  // the tunnel. When more arrive in one read than fit, the oldest is
  // forgotten: the server then keeps that caller until its own timeout.
  if (refusals_.full()) {
    refusals_.pop();
    ++stats_.refusals_dropped;
  }
  refusals_.push(wire);
}

void Session::open_channel(const WireId& wire, const Address& remote) {
  if (table_find(wire)) return fail(errc::protocol_error);
  if (remote.is_unspecified() || (access_ && !access_->permits(remote)) || table_used_ >= config_.max_channels) {
    return refuse(wire);
  }

  std::uint32_t index;
  if (!free_slots_.empty()) {
    index = free_slots_.back();
    free_slots_.pop_back();
  } else {
    index = static_cast<std::uint32_t>(channels_.size());
    channels_.emplace_back();
  }
  {
    Channel& channel = channels_[index];
    channel.wire = wire;
    channel.remote = remote;
    channel.state = Channel::State::open;
  }
  table_insert(wire, index);
  ++stats_.channels_open;

  const ChannelId id = handle(index);
  const bool accepted = events_.on_channel(id, remote);
  Channel& channel = channels_[index];
  // The callback cannot have freed the slot: a channel it closed waits for its
  // Close frame, and a session it stopped is taken apart when this call
  // returns. After stop() only the last call is left to report.
  if (accepted) {
    channel.notify = true;
    ++stats_.channels_opened;
    if (!ended_) sync_writable(index);  // what a write inside on_channel could not report
    return;
  }
  ++stats_.channels_declined;
  if (!ended_ && channel.state != Channel::State::closing) begin_close(index, {});
}

void Session::deliver(std::span<const std::byte> data) {
  Channel* channel = find(payload_channel_);
  if (channel == nullptr || channel->state != Channel::State::open) return;
  stats_.bytes_received += data.size();
  if (!channel->want) {
    // The consumer said stop and has to keep what still arrives. That is
    // expected: a Pause takes a round trip, some peers do not act on it, and
    // version 0 has none. The count bounds what such a consumer must hold.
    channel->unwanted += data.size();
    input_held_ += data.size();
    if (channel->unwanted > config_.budgets.channel_input_limit) {
      return begin_close(payload_channel_.index, errc::channel_input_limit);
    }
    if (input_held_ > config_.budgets.input_limit) {
      shed_input();
      if (channel->state != Channel::State::open) return;
    }
  }
  events_.on_data(payload_channel_, data);
}

void Session::shed_input() {
  // The channel that happens to cross the line is not the one to blame: close
  // the largest holder, so that many small ones survive one big one.
  while (input_held_ > config_.budgets.input_limit) {
    std::uint32_t largest = 0;
    std::size_t most = 0;
    for (std::uint32_t index = 0; index < channels_.size(); ++index) {
      const Channel& channel = channels_[index];
      if (channel.state == Channel::State::open && channel.unwanted > most) {
        most = channel.unwanted;
        largest = index;
      }
    }
    if (most == 0) return;
    begin_close(largest, errc::input_limit);
  }
}

void Session::remote_close(std::uint32_t index) {
  Channel& channel = channels_[index];
  // Our own Close is being written; the slot is released when that completes.
  if (channel.close_in_flight) return;
  const ChannelId id = handle(index);
  const bool notify = channel.notify;
  const std::error_code ec = channel.reason;
  release(index);
  if (notify) events_.on_close(id, ec);
}

}  // namespace snitun
