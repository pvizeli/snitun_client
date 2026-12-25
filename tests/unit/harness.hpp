// SPDX-License-Identifier: MPL-2.0
// Drives one Session against the test-side server codec, with a manual clock.
#pragma once

#include <algorithm>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "check.hpp"
#include "peer.hpp"
#include "snitun/session.hpp"

namespace harness {

using peer::Bytes;
using namespace std::chrono_literals;

inline Bytes test_key() {
  Bytes key(32);
  for (std::size_t i = 0; i < key.size(); ++i) key[i] = static_cast<std::byte>((i * 7 + 3) & 0xFF);
  return key;
}

inline Bytes test_iv() {
  Bytes iv(16);
  for (std::size_t i = 0; i < iv.size(); ++i) iv[i] = static_cast<std::byte>((i * 13 + 1) & 0xFF);
  return iv;
}

inline Bytes test_token(std::size_t size = 200) {
  Bytes token = peer::pattern(size, 9);
  token[0] = std::byte{'g'};
  token[1] = std::byte{'A'};
  return token;
}

inline snitun::Credentials credentials(unsigned version) {
  snitun::Credentials out;
  out.token = snitun::Secret(test_token());
  out.aes_key = snitun::Secret(test_key());
  out.aes_iv = snitun::Secret(test_iv());
  out.protocol_version = version;
  return out;
}

/// A buffer handed to the session with `OwnedBuffer`; counts its releases.
struct Owned {
  explicit Owned(Bytes bytes) : data(std::move(bytes)) {}
  snitun::OwnedBuffer buffer() {
    return {data.data(), data.size(), [](void* owner) noexcept { ++static_cast<Owned*>(owner)->released; }, this};
  }
  Bytes data;
  int released = 0;
};

struct Harness : snitun::SessionEvents {
  explicit Harness(unsigned version, snitun::SessionConfig config = {})
      : server(test_key(), test_iv(), version),
        session(std::make_unique<snitun::Session>(config, credentials(version), snitun::evp_crypto(), *this)) {}

  // --- events ---
  void on_established() noexcept override {
    log.push_back("established");
    if (established_hook) established_hook();
  }
  bool on_channel(snitun::ChannelId id, const snitun::Address& remote) noexcept override {
    log.push_back("channel " + std::to_string(id.index));
    channels.push_back(id);
    addresses.push_back(remote);
    return channel_hook ? channel_hook(id) : true;
  }
  void on_data(snitun::ChannelId id, std::span<const std::byte> data) noexcept override {
    CHECK(!closed.contains(key(id)));
    if (keep_data) {
      Bytes& all = received[key(id)];
      all.insert(all.end(), data.begin(), data.end());
    }
    received_bytes += data.size();
    ++data_calls;
    if (data_hook) data_hook(id, data);
  }
  void on_writable(snitun::ChannelId id, bool writable) noexcept override {
    CHECK(!closed.contains(key(id)));
    log.push_back("writable " + std::to_string(id.index) + (writable ? " yes" : " no"));
    if (writable_hook) writable_hook(id, writable);
  }
  void on_close(snitun::ChannelId id, std::error_code ec) noexcept override {
    CHECK(!closed.contains(key(id)));
    CHECK(!end);
    closed[key(id)] = ec;
    log.push_back("close " + std::to_string(id.index) + " " + std::to_string(ec.value()));
    if (close_hook) close_hook(id, ec);
  }
  void on_end(std::error_code ec) noexcept override {
    CHECK(!end);
    end = ec;
    log.push_back("end " + std::to_string(ec.value()));
    if (end_hook) end_hook();
  }

  static std::uint64_t key(snitun::ChannelId id) {
    return (static_cast<std::uint64_t>(id.generation) << 32) | id.index;
  }

  // --- driving ---
  void feed(Bytes bytes) { session->feed(bytes, now); }

  /// The next batch as one byte string; empty if there is none. Not yet written.
  Bytes take() {
    Bytes out;
    const auto batch = session->next_batch(now);
    last_buffers = batch.size();
    for (const snitun::ConstBuffer& buffer : batch) {
      const auto* p = static_cast<const std::byte*>(buffer.data);
      out.insert(out.end(), p, p + buffer.size);
    }
    return out;
  }

  /// Hands one batch to the server without reporting the write as complete.
  /// False if there was nothing to write.
  bool begin_write() {
    const Bytes bytes = take();
    if (bytes.empty()) return false;
    server.absorb(bytes);
    return true;
  }

  /// Writes one batch to the server. False if there was nothing to write.
  bool step() {
    if (!begin_write()) return false;
    session->batch_written(now);
    return true;
  }

  void flush() {
    while (session->wants_write()) {
      if (!step()) break;
    }
  }

  void handshake() {
    REQUIRE(!session->start(now + 30s));
    const Bytes token = take();
    CHECK(token == test_token());
    session->batch_written(now);
    feed(server.challenge());
    const Bytes answer = take();
    CHECK(server.answer_matches(answer));
    session->batch_written(now);
    REQUIRE(session->established());
    log.clear();
  }

  snitun::ChannelId open(unsigned n) {
    const std::size_t before = channels.size();
    feed(server.open4(peer::make_id(n)));
    REQUIRE(channels.size() == before + 1);
    return channels.back();
  }

  void advance(std::chrono::milliseconds by) {
    now += by;
    session->on_time(now);
  }

  /// Frames of one type the server decoded so far.
  std::vector<peer::Frame> frames(std::uint8_t type) const {
    std::vector<peer::Frame> out;
    for (const peer::Frame& frame : server.frames) {
      if (frame.type == type) out.push_back(frame);
    }
    return out;
  }

  Bytes sent_data(unsigned n) const {
    Bytes out;
    for (const peer::Frame& frame : server.frames) {
      if (frame.type == peer::type_data && frame.id == peer::make_id(n)) peer::append(out, frame.payload);
    }
    return out;
  }

  bool has_log(const std::string& line) const { return std::find(log.begin(), log.end(), line) != log.end(); }

  peer::Server server;
  std::unique_ptr<snitun::Session> session;
  snitun::TimePoint now = snitun::TimePoint{} + 1h;

  std::vector<std::string> log;
  std::vector<snitun::ChannelId> channels;
  std::vector<snitun::Address> addresses;
  std::map<std::uint64_t, Bytes> received;
  std::map<std::uint64_t, std::error_code> closed;
  std::optional<std::error_code> end;
  std::size_t data_calls = 0;
  std::size_t received_bytes = 0;
  bool keep_data = true;  // false for tests that move hundreds of megabytes
  std::size_t last_buffers = 0;

  std::function<void()> established_hook;
  std::function<bool(snitun::ChannelId)> channel_hook;
  std::function<void(snitun::ChannelId, std::span<const std::byte>)> data_hook;
  std::function<void(snitun::ChannelId, bool)> writable_hook;
  std::function<void(snitun::ChannelId, std::error_code)> close_hook;
  std::function<void()> end_hook;
};

}  // namespace harness
