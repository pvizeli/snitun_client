// SPDX-License-Identifier: MPL-2.0
// Construction, the handshake's start, the end of the session, and time.
#include "internal.hpp"

#include <algorithm>
#include <cassert>
#include <cstring>
#include <utility>

namespace snitun {

namespace {

// The finishing steps of SplitMix64: every input bit changes every output bit
// with a probability near one half.
std::uint64_t mix(std::uint64_t value) noexcept {
  value ^= value >> 30;
  value *= 0xBF58476D1CE4E5B9ull;
  value ^= value >> 27;
  value *= 0x94D049BB133111EBull;
  return value ^ (value >> 31);
}

}  // namespace

std::uint64_t hash_channel_id(const std::byte* id, std::uint64_t seed) noexcept {
  std::uint64_t first;
  std::uint64_t second;
  std::memcpy(&first, id, sizeof first);
  std::memcpy(&second, id + 8, sizeof second);
  // The table takes the low bits. A single multiplication would not do: it
  // carries input bits upward only, so the high bytes of the ID would never
  // reach them. Each half goes through a full mix.
  return mix(mix(first ^ seed) ^ second);
}

Session::Session(const SessionConfig& config, Credentials credentials, const Crypto& crypto, SessionEvents& events)
    : config_(config), credentials_(std::move(credentials)), crypto_(crypto), events_(events) {
  // The limits that were left at 0 take the default of the protocol version.
  const std::size_t input_default = version() == 0 ? Budgets::default_input_limit_v0 : Budgets::default_input_limit;
  if (config_.budgets.channel_input_limit == 0) config_.budgets.channel_input_limit = input_default;
  // The total is never below what one channel may hold, or raising only the
  // channel's limit would change nothing.
  if (config_.budgets.input_limit == 0) {
    config_.budgets.input_limit = std::max(input_default, config_.budgets.channel_input_limit);
  }

  headers_.resize(max_batch_headers * header_size);
  buffers_.reserve(Session::max_batch_buffers);
  flight_.reserve(Session::max_batch_buffers / 2);
  // start() refuses an unusable configuration; nothing is sized by it here.
  if (validate(config_)) return;

  // Everything whose size follows from `max_channels` is taken here, so that
  // no later call has to allocate for it.
  const std::size_t slots = config_.max_channels;
  channels_.reserve(slots);
  free_slots_.reserve(slots);
  ended_channels_.reserve(slots);
  flight_closes_.reserve(max_batch_control);
  ready_.reserve(slots);
  control_.reserve(slots);
  refusals_.reserve(max_refusals);
  std::size_t table_size = 16;
  while (table_size < slots * 2) table_size *= 2;  // at most half full
  table_.assign(table_size, 0);
}

Session::~Session() {
  if (encryptor_ != nullptr) crypto_.cipher_free(crypto_.ctx, encryptor_);
  if (decryptor_ != nullptr) crypto_.cipher_free(crypto_.ctx, decryptor_);
  // Queues first: what is in flight is detached by that and freed below.
  for (Channel& channel : channels_) discard_queue(channel);
  for (const Flight& flight : flight_) {
    if (--flight.block->frames_in_flight == 0) destroy(flight.block);
  }
  for (Block* head : free_blocks_) {
    while (head != nullptr) destroy(std::exchange(head, head->next));
  }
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

std::error_code Session::validate(const SessionConfig& config) noexcept {
  const Budgets& budgets = config.budgets;
  const bool usable = config.max_channels >= 1 && config.max_channels <= max_channels_limit &&
                      budgets.channel_output_low < budgets.channel_output_high &&
                      budgets.channel_output_high <= budgets.channel_output_limit &&
                      budgets.output_low < budgets.output_high;
  return usable ? std::error_code{} : std::make_error_code(std::errc::invalid_argument);
}

std::error_code Session::start(TimePoint deadline) {
  if (handshake_ != Handshake::idle || ended_) return errc::stopped;
  if (const std::error_code ec = validate(config_)) return ec;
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
  std::memcpy(&table_seed_, seed.data(), sizeof table_seed_);

  handshake_ = Handshake::token;
  handshake_deadline_ = deadline;
  return {};
}

void Session::fail(std::error_code ec) noexcept {
  if (ended_) return;
  ended_ = true;
  end_code_ = ec;
  teardown_pending_ = true;
}

// What the outermost call into the session does last.
void Session::settle() {
  // Queued output goes away in many places (a batch was written, a channel
  // was closed or aborted, a drain time passed), so the block is lifted here,
  // not in each of them. Otherwise producers would wait for a batch that is
  // not due.
  if (!ended_ && output_blocked_ && output_held_ <= config_.budgets.output_low) {
    output_blocked_ = false;
    sync_all_writable();
  }
  if (teardown_pending_) teardown();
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
  std::fill(table_.begin(), table_.end(), 0u);
  table_used_ = 0;
  last_valid_ = false;
  draining_ = 0;
  stats_.channels_open = 0;
  input_held_ = 0;
  ready_.clear();
  control_.clear();
  refusals_.clear();
  pong_count_ = 0;
  // The driver's write may still read the token, like any other batch.
  if (!(in_flight_ && handshake_ == Handshake::token_flight)) credentials_.token.clear();
  if (encryptor_ != nullptr) crypto_.cipher_free(crypto_.ctx, std::exchange(encryptor_, nullptr));
  if (decryptor_ != nullptr) crypto_.cipher_free(crypto_.ctx, std::exchange(decryptor_, nullptr));
  // Blocks of a batch in flight stay until `batch_written` or the destructor:
  // the driver's write may still read them.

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
  assert(depth_ == 0);  // not from a callback
  Scope scope(*this);
  fail(established_ ? errc::connection_lost : errc::handshake_closed);
}

bool Session::set_access_list(std::optional<AccessList> list) {
  if (list && !list->valid()) return false;
  access_ = std::move(list);
  return true;
}

void Session::establish(TimePoint now) {
  established_ = true;
  next_ping_ = now + ping_interval;
  events_.on_established();
}

std::optional<TimePoint> Session::next_deadline() const noexcept {
  if (ended_ || handshake_ == Handshake::idle) return std::nullopt;
  if (!established_) return handshake_deadline_;
  TimePoint deadline = (ping_owed_ || ping_outstanding_) ? ping_deadline_ : next_ping_;
  if (draining_ != 0) deadline = std::min(deadline, drain_min_);
  return deadline;
}

void Session::on_time(TimePoint now) {
  assert(depth_ == 0);  // not from a callback
  Scope scope(*this);
  if (ended_ || handshake_ == Handshake::idle) return;
  if (!established_) {
    if (now >= handshake_deadline_) fail(errc::connect_timeout);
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

  if (draining_ != 0 && now >= drain_min_) {
    bool first = true;
    for (std::uint32_t index = 0; index < channels_.size(); ++index) {
      Channel& channel = channels_[index];
      if (channel.state != Channel::State::flushing) continue;
      if (now >= channel.drain_deadline) {
        begin_close(index, errc::drain_timeout);
      } else if (std::exchange(first, false) || channel.drain_deadline < drain_min_) {
        drain_min_ = channel.drain_deadline;
      }
    }
  }
}

}  // namespace snitun
