// SPDX-License-Identifier: MPL-2.0
#include "snitun/session.hpp"

#include <algorithm>
#include <cstring>
#include <new>
#include <utility>

namespace snitun {

namespace {

constexpr std::size_t header_size = 32;
constexpr std::size_t offset_type = 16;
constexpr std::size_t offset_size = 17;
constexpr std::size_t offset_extra = 21;
constexpr std::size_t extra_size = 11;

constexpr std::uint8_t type_new = 0x01;
constexpr std::uint8_t type_data = 0x02;
constexpr std::uint8_t type_close = 0x04;
constexpr std::uint8_t type_ping = 0x08;
constexpr std::uint8_t type_pause = 0x16;
constexpr std::uint8_t type_resume = 0x32;

constexpr std::size_t max_token_size = 2048;
constexpr std::uint32_t max_inbound_payload = 4 * 1024 * 1024;
constexpr std::size_t large_block = 64 * 1024;
constexpr std::size_t small_block = 4 * 1024;
constexpr std::size_t max_free_blocks = 16;
constexpr std::size_t max_batch_bytes = 256 * 1024;
constexpr std::size_t max_batch_buffers = 64;
constexpr std::size_t max_batch_control = 64;
constexpr std::size_t max_pongs = 16;
// One ping, the pongs, the control frames and a header per data frame.
constexpr std::size_t max_batch_headers = 1 + max_pongs + max_batch_control + max_batch_buffers / 2;
constexpr std::uint32_t large_frame = 8192;

constexpr std::chrono::seconds ping_interval{50};
constexpr std::chrono::seconds ping_timeout{90};

std::byte to_byte(std::uint8_t value) noexcept { return static_cast<std::byte>(value); }

}  // namespace

struct Session::Block {
  Block* next;
  std::uint32_t read;
  std::uint32_t write;
  std::uint32_t capacity;

  std::byte* data() noexcept { return reinterpret_cast<std::byte*>(this + 1); }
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
  std::size_t queued = 0;  // bytes not yet written, including those in flight
  std::size_t flight = 0;
  std::size_t unwanted = 0;  // received since the consumer said stop
  TimePoint drain_deadline{};
  std::error_code reason;
};

class Session::Scope {
 public:
  explicit Scope(Session& session) noexcept : session_(session) { ++session_.depth_; }
  ~Scope() {
    if (--session_.depth_ == 0 && session_.teardown_pending_) session_.teardown();
  }
  Scope(const Scope&) = delete;
  Scope& operator=(const Scope&) = delete;

 private:
  Session& session_;
};

std::size_t Session::WireIdHash::operator()(const WireId& id) const noexcept {
  std::uint64_t value;
  std::memcpy(&value, id.bytes.data(), sizeof value);
  value = (value ^ seed) * 0x9E3779B97F4A7C15ull;
  return static_cast<std::size_t>(value ^ (value >> 32));
}

void Session::Ring::push(std::uint32_t value) {
  if (count_ == items_.size()) {
    std::vector<std::uint32_t> grown(std::max<std::size_t>(16, items_.size() * 2));
    for (std::size_t i = 0; i < count_; ++i) grown[i] = items_[(head_ + i) % items_.size()];
    items_ = std::move(grown);
    head_ = 0;
  }
  items_[(head_ + count_) % items_.size()] = value;
  ++count_;
}

std::uint32_t Session::Ring::pop() noexcept {
  const std::uint32_t value = items_[head_];
  head_ = (head_ + 1) % items_.size();
  --count_;
  return value;
}

Session::Session(const SessionConfig& config, Credentials credentials, const Crypto& crypto, SessionEvents& events)
    : config_(config), credentials_(std::move(credentials)), crypto_(crypto), events_(events) {
  version_ = credentials_.protocol_version;
  throttling_ = credentials_.throttling;
  headers_.resize(max_batch_headers * header_size);
  buffers_.reserve(max_batch_buffers);
  flight_.reserve(max_batch_buffers / 2);
}

Session::~Session() {
  if (encryptor_ != nullptr) crypto_.cipher_free(crypto_.ctx, encryptor_);
  if (decryptor_ != nullptr) crypto_.cipher_free(crypto_.ctx, decryptor_);
  for (const Flight& flight : flight_) {
    if (flight.block != nullptr) ::operator delete(flight.block);
  }
  for (Channel& channel : channels_) free_blocks(std::exchange(channel.head, nullptr));
  free_blocks(free_large_);
  free_blocks(free_small_);
}

std::error_code Session::validate(const Credentials& credentials) noexcept {
  if (credentials.protocol_version > 2) return errc::unsupported_version;
  const auto token = credentials.token.bytes();
  // The server tells a client from a TLS caller by these two bytes.
  if (token.size() < 2 || token.size() > max_token_size || token[0] != std::byte{'g'} || token[1] != std::byte{'A'}) {
    return errc::token_invalid;
  }
  if (credentials.aes_key.size() != 32 || credentials.aes_iv.size() != 16) return errc::token_invalid;
  return {};
}

std::error_code Session::start(TimePoint now, TimePoint deadline) {
  (void)now;
  if (handshake_ != Handshake::idle || ended_) return errc::stopped;
  if (const std::error_code ec = validate(credentials_)) return ec;

  const std::byte* key = credentials_.aes_key.bytes().data();
  const std::byte* iv = credentials_.aes_iv.bytes().data();
  encryptor_ = crypto_.cipher_new(crypto_.ctx, true, key, iv);
  decryptor_ = crypto_.cipher_new(crypto_.ctx, false, key, iv);
  credentials_.aes_key.clear();
  credentials_.aes_iv.clear();
  std::array<std::byte, 8> seed{};
  if (encryptor_ == nullptr || decryptor_ == nullptr || !crypto_.random_bytes(crypto_.ctx, seed.data(), seed.size())) {
    credentials_.token.clear();
    ended_ = true;
    return errc::crypto_failed;
  }
  WireIdHash hash;
  std::memcpy(&hash.seed, seed.data(), sizeof hash.seed);
  by_wire_ = std::unordered_map<WireId, std::uint32_t, WireIdHash>(0, hash);

  handshake_ = Handshake::token;
  handshake_deadline_ = deadline;
  return {};
}

// --- lifecycle ---------------------------------------------------------------

void Session::fail(std::error_code ec) noexcept {
  if (ended_) return;
  ended_ = true;
  end_code_ = ec;
  teardown_pending_ = true;
}

void Session::teardown() {
  teardown_pending_ = false;
  ended_channels_.clear();
  for (std::uint32_t index = 0; index < channels_.size(); ++index) {
    Channel& channel = channels_[index];
    if (channel.state == Channel::State::free) continue;
    if (channel.notify) ended_channels_.push_back({handle(index), channel.reason ? channel.reason : end_code_});
    discard_queue(channel);
    channel.state = Channel::State::free;
    ++channel.generation;
  }
  by_wire_.clear();
  last_valid_ = false;
  live_ = 0;
  draining_ = 0;
  stats_.channels_open = 0;
  input_held_ = 0;
  ready_.clear();
  control_.clear();
  refusals_.clear();
  pong_count_ = 0;
  credentials_.token.clear();
  if (encryptor_ != nullptr) crypto_.cipher_free(crypto_.ctx, std::exchange(encryptor_, nullptr));
  if (decryptor_ != nullptr) crypto_.cipher_free(crypto_.ctx, std::exchange(decryptor_, nullptr));
  // Blocks of a batch in flight stay until the destructor: the driver's write
  // may still read them.

  for (std::size_t i = 0; i < ended_channels_.size(); ++i) {
    const Ended ended = ended_channels_[i];
    events_.on_close(ended.id, ended.ec);
  }
  ended_channels_.clear();
  events_.on_end(end_code_);
}

void Session::stop() {
  Scope scope(*this);
  fail(errc::stopped);
}

void Session::transport_closed() {
  Scope scope(*this);
  fail(established_ ? errc::connection_lost : errc::handshake_closed);
}

void Session::set_access_list(std::optional<AccessList> list) { access_ = std::move(list); }

void Session::establish(TimePoint now) {
  established_ = true;
  next_ping_ = now + ping_interval;
  events_.on_established();
}

// --- input -------------------------------------------------------------------

bool Session::decrypt(std::byte* data, std::size_t size) {
  if (crypto_.cipher_update(crypto_.ctx, decryptor_, data, size)) return true;
  fail(errc::crypto_failed);
  return false;
}

void Session::feed(std::span<std::byte> data, TimePoint now) {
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
      if (version_ >= 2) {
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
      if (std::memcmp(extra, "ping", 4) != 0 || pong_count_ == max_pongs) return fail(errc::protocol_error);
      pongs_[pong_count_++] = wire;
      return;
    }
    case type_pause:
    case type_resume: {
      if (size != 0) return fail(errc::protocol_error);
      if (version_ == 0) return;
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
  // Bounded like every other control state: a server that opens channels
  // faster than their refusals can be written loses the connection.
  if (refusals_.size() >= config_.max_channels) return fail(errc::budget_exceeded);
  refusals_.push_back(wire);
}

void Session::open_channel(const WireId& wire, const Address& remote) {
  if (by_wire_.find(wire) != by_wire_.end()) return fail(errc::protocol_error);
  if (remote.is_unspecified() || (access_ && !access_->permits(remote)) || live_ >= config_.max_channels) {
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
  by_wire_.emplace(wire, index);
  ++live_;
  ++stats_.channels_open;

  const ChannelId id = handle(index);
  const bool accepted = events_.on_channel(id, remote);
  Channel& channel = channels_[index];
  if (channel.generation != id.generation || channel.state == Channel::State::free) return;  // session ended
  if (accepted) {
    channel.notify = true;
    ++stats_.channels_opened;
    return;
  }
  ++stats_.channels_refused;
  if (channel.state != Channel::State::closing) begin_close(index, {});
}

void Session::deliver(std::span<const std::byte> data) {
  Channel* channel = find(payload_channel_);
  if (channel == nullptr || channel->state != Channel::State::open) return;
  stats_.bytes_received += data.size();
  if (!channel->want) {
    channel->unwanted += data.size();
    input_held_ += data.size();
    // Without flow control (v0) the peer cannot be asked to stop, so only the
    // connection-wide bound applies.
    if (version_ >= 1 && channel->unwanted > config_.budgets.channel_input_limit) {
      return begin_close(payload_channel_.index, errc::channel_overflow);
    }
    if (input_held_ > config_.budgets.input_limit) {
      return begin_close(payload_channel_.index, errc::budget_exceeded);
    }
  }
  events_.on_data(payload_channel_, data);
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

// --- channels ----------------------------------------------------------------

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
  free_blocks(std::exchange(channel.head, nullptr));
  channel.tail = nullptr;
  output_held_ -= channel.queued - channel.flight;
  channel.queued = channel.flight;
}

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
  --live_;
}

void Session::sync_writable(std::uint32_t index) {
  Channel& channel = channels_[index];
  if (channel.state != Channel::State::open) return;
  const bool writable = !channel.high && !output_blocked_;
  if (writable == channel.writable) return;
  channel.writable = writable;
  events_.on_writable(handle(index), writable);
}

void Session::sync_all_writable() {
  for (std::uint32_t index = 0; index < channels_.size() && !ended_; ++index) sync_writable(index);
}

bool Session::write(ChannelId id, std::span<const std::byte> data) {
  Scope scope(*this);
  Channel* found = find(id);
  if (ended_ || found == nullptr || found->state != Channel::State::open) return false;
  Channel& channel = *found;
  if (data.empty()) return true;
  if (channel.queued + data.size() > config_.budgets.channel_output_limit) {
    begin_close(id.index, errc::channel_output_limit);
    return false;
  }

  const std::size_t size = data.size();
  while (!data.empty()) {
    Block* tail = channel.tail;
    if (tail == nullptr || tail->write == tail->capacity) {
      tail = take_block(data.size());
      if (channel.tail != nullptr) {
        channel.tail->next = tail;
      } else {
        channel.head = tail;
      }
      channel.tail = tail;
    }
    const std::size_t part = std::min<std::size_t>(tail->capacity - tail->write, data.size());
    std::memcpy(tail->data() + tail->write, data.data(), part);
    tail->write += static_cast<std::uint32_t>(part);
    data = data.subspan(part);
  }
  channel.queued += size;
  output_held_ += size;
  if (!channel.in_ready && !channel.peer_paused) {
    channel.in_ready = true;
    ready_.push(id.index);
  }

  if (channel.queued >= config_.budgets.channel_output_high) channel.high = true;
  if (!output_blocked_ && output_held_ >= config_.budgets.output_high) {
    output_blocked_ = true;
    sync_all_writable();
  } else {
    sync_writable(id.index);
  }
  return true;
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
  if (version_ >= 1) want_control(id.index);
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

// --- output ------------------------------------------------------------------

Session::Block* Session::take_block(std::size_t wanted) {
  const bool large = wanted > small_block;
  Block*& free_list = large ? free_large_ : free_small_;
  Block* block = free_list;
  if (block != nullptr) {
    free_list = block->next;
    --(large ? free_large_count_ : free_small_count_);
  } else {
    const std::size_t capacity = large ? large_block : small_block;
    block = static_cast<Block*>(::operator new(sizeof(Block) + capacity));
    block->capacity = static_cast<std::uint32_t>(capacity);
  }
  block->next = nullptr;
  block->read = 0;
  block->write = 0;
  return block;
}

void Session::recycle(Block* block) noexcept {
  const bool large = block->capacity == large_block;
  std::size_t& count = large ? free_large_count_ : free_small_count_;
  if (count == max_free_blocks) {
    ::operator delete(block);
    return;
  }
  Block*& free_list = large ? free_large_ : free_small_;
  block->next = free_list;
  free_list = block;
  ++count;
}

void Session::free_blocks(Block* head) noexcept {
  while (head != nullptr) {
    Block* next = head->next;
    ::operator delete(head);
    head = next;
  }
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
  return ping_owed_ || pong_count_ != 0 || !refusals_.empty() || !control_.empty() || (!throttled_ && !ready_.empty());
}

std::span<const ConstBuffer> Session::next_batch(TimePoint now) {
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
  flight_large_frames_ = 0;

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

  std::size_t control = 0;
  for (; control < max_batch_control && !refusals_.empty(); ++control) {
    if (put_header(refusals_.front(), type_close, 0) == nullptr) return {};
    refusals_.pop_front();
  }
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

  // Data: one frame per channel per turn.
  std::size_t bytes = 0;
  while (!throttled_ && bytes < max_batch_bytes && buffers_.size() + 2 <= max_batch_buffers && !ready_.empty()) {
    const std::uint32_t index = ready_.pop();
    Channel& channel = channels_[index];
    channel.in_ready = false;
    if (channel.peer_paused || channel.head == nullptr) continue;

    Block* block = channel.head;
    channel.head = block->next;
    if (channel.head == nullptr) channel.tail = nullptr;
    const std::uint32_t size = block->write - block->read;
    std::byte* header = put_header(channel.wire, type_data, size);
    if (header == nullptr) {
      ::operator delete(block);
      return {};
    }
    // The block now belongs to the write; the channel may go away meanwhile.
    flight_.push_back({index, channel.generation, size, block});
    channel.flight += size;
    buffers_.push_back({header, header_size});
    buffers_.push_back({block->data() + block->read, size});
    bytes += size;
    if (size >= large_frame) ++flight_large_frames_;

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
  Scope scope(*this);
  if (!in_flight_) return;
  in_flight_ = false;
  if (ended_) return;

  if (handshake_ == Handshake::token_flight) {
    credentials_.token.clear();
    handshake_ = Handshake::wait;
    return;
  }
  if (handshake_ == Handshake::answer_flight) {
    handshake_ = Handshake::done;
    if (!established_) establish(now);
    return;
  }

  // State first, callbacks afterwards.
  for (Flight& flight : flight_) {
    output_held_ -= flight.size;
    stats_.bytes_sent += flight.size;
    recycle(std::exchange(flight.block, nullptr));
    Channel& channel = channels_[flight.index];
    if (channel.generation != flight.generation) continue;
    channel.queued -= flight.size;
    channel.flight -= flight.size;
    if (channel.high && channel.queued <= config_.budgets.channel_output_low) channel.high = false;
  }
  if (throttling_ != 0 && flight_large_frames_ != 0) {
    throttled_ = true;
    throttle_until_ = now + std::chrono::duration_cast<Clock::duration>(
                                std::chrono::duration<double>(static_cast<double>(flight_large_frames_) / throttling_));
  }
  const bool unblocked = output_blocked_ && output_held_ < config_.budgets.output_low;
  if (unblocked) output_blocked_ = false;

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

  if (unblocked) {
    sync_all_writable();
  } else {
    for (std::size_t i = 0; i < flight_.size() && !ended_; ++i) {
      const Flight flight = flight_[i];
      if (channels_[flight.index].generation == flight.generation) sync_writable(flight.index);
    }
  }
  flight_.clear();
}

// --- time --------------------------------------------------------------------

std::optional<TimePoint> Session::next_deadline() const noexcept {
  if (ended_ || handshake_ == Handshake::idle) return std::nullopt;
  if (!established_) return handshake_deadline_;
  TimePoint deadline = (ping_owed_ || ping_outstanding_) ? ping_deadline_ : next_ping_;
  if (throttled_) deadline = std::min(deadline, throttle_until_);
  if (draining_ != 0) deadline = std::min(deadline, drain_min_);
  return deadline;
}

void Session::on_time(TimePoint now) {
  Scope scope(*this);
  if (ended_ || handshake_ == Handshake::idle) return;
  if (!established_) {
    if (now >= handshake_deadline_) fail(errc::timeout);
    return;
  }

  if (ping_owed_ || ping_outstanding_) {
    if (now >= ping_deadline_) return fail(errc::ping_timeout);
  } else if (now >= next_ping_) {
    // The deadline also covers a write that makes no progress: it restarts
    // when the ping is handed to the transport.
    ping_owed_ = true;
    ping_deadline_ = now + ping_timeout;
  }
  if (throttled_ && now >= throttle_until_) throttled_ = false;

  if (draining_ != 0 && now >= drain_min_) {
    bool first = true;
    for (std::uint32_t index = 0; index < channels_.size(); ++index) {
      Channel& channel = channels_[index];
      if (channel.state != Channel::State::flushing) continue;
      if (now >= channel.drain_deadline) {
        begin_close(index, errc::timeout);
      } else if (std::exchange(first, false) || channel.drain_deadline < drain_min_) {
        drain_min_ = channel.drain_deadline;
      }
    }
  }
}

}  // namespace snitun
