// SPDX-License-Identifier: MPL-2.0
// Micro benchmark of the session's data path, without sockets.
//
//   bench_session            seven rounds per case, about 40 s in all
//   bench_session --quick    one short round per case: a smoke test
//
// A case is named kind/payload size/open channels.
//
// write/copy   Every channel gets one write of the given size, then the
//              batches are taken and reported as written. The producer passes
//              a view of a buffer it reuses; the session copies it.
// write/owned  The same, with a buffer from the producer's own free list,
//              which gets it back when it was written. The session does not
//              touch the payload.
// feed         Data frames of the given payload size arrive in reads of about
//              256 KiB, in turn for every channel. Building the frames is not
//              timed and takes far longer than feeding them, so these rounds
//              are short. The session does not touch the payload here either.
//
// The time is per write or per frame. A rate in MiB/s is given only for
// write/copy, the one case whose cost depends on the payload; for the others
// a rate would only restate the payload size. Filling the producer's buffer is
// not part of any case.
//
// write/copy grows with the number of channels once the bytes queued between
// two flushes no longer fit the processor's caches (16 KiB times 1000 channels
// is 16 MiB). write/owned shows the session's own cost for the same load.
//
// The numbers are for comparing two builds on one machine. They leave out
// what a real connection spends most of its time on: the socket and TLS.
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "../tests/unit/peer.hpp"
#include "snitun/session.hpp"

namespace {

using Clock = std::chrono::steady_clock;
using std::chrono::duration;

struct Sink final : snitun::SessionEvents {
  void on_established() noexcept override {}
  bool on_channel(snitun::ChannelId id, const snitun::Address&) noexcept override {
    channels.push_back(id);
    return true;
  }
  void on_data(snitun::ChannelId, std::span<const std::byte> data) noexcept override { received += data.size(); }
  void on_writable(snitun::ChannelId, bool) noexcept override {}
  void on_close(snitun::ChannelId, std::error_code) noexcept override { failed = true; }
  void on_end(std::error_code) noexcept override { failed = true; }

  std::vector<snitun::ChannelId> channels;
  std::size_t received = 0;
  bool failed = false;
};

peer::Bytes key_bytes(std::size_t size) { return peer::pattern(size, 3); }

snitun::Credentials credentials() {
  peer::Bytes token = peer::pattern(200, 9);
  token[0] = std::byte{'g'};
  token[1] = std::byte{'A'};
  snitun::Credentials out;
  out.token = snitun::Secret(token);
  out.aes_key = snitun::Secret(key_bytes(32));
  out.aes_iv = snitun::Secret(key_bytes(16));
  out.protocol_version = 1;
  return out;
}

/// An established session with open channels and the server's codec.
struct Rig {
  explicit Rig(unsigned channel_count)
      : server(key_bytes(32), key_bytes(16), 1), session({}, credentials(), snitun::evp_crypto(), sink) {
    const auto now = Clock::now();
    if (session.start(now + std::chrono::seconds(30))) std::abort();
    flush();
    feed(server.challenge());
    flush();
    for (unsigned n = 0; n < channel_count; ++n) feed(server.open4(peer::make_id(n)));
    if (sink.channels.size() != channel_count || !session.established()) std::abort();
  }

  void feed(peer::Bytes bytes) { session.feed(bytes, Clock::now()); }

  /// Takes every batch, as a driver whose writes complete at once.
  void flush() {
    const auto now = Clock::now();
    while (session.wants_write()) {
      for (const snitun::ConstBuffer& buffer : session.next_batch(now)) written += buffer.size;
      session.batch_written(now);
    }
  }

  Sink sink;
  peer::Server server;
  snitun::Session session;
  std::size_t written = 0;
};

/// The producer's buffers for the owned case: handed out, and taken back by
/// the release function.
class BufferPool {
 public:
  explicit BufferPool(std::size_t size) : size_(size) {}
  ~BufferPool() {
    for (Buffer* buffer : free_) std::free(buffer);
  }
  BufferPool(const BufferPool&) = delete;
  BufferPool& operator=(const BufferPool&) = delete;

  snitun::OwnedBuffer take() {
    Buffer* buffer;
    if (free_.empty()) {
      buffer = static_cast<Buffer*>(std::malloc(sizeof(Buffer) + size_));
      buffer->pool = this;
    } else {
      buffer = free_.back();
      free_.pop_back();
    }
    return {reinterpret_cast<std::byte*>(buffer + 1), size_,
            [](void* owner) noexcept {
              auto* returned = static_cast<Buffer*>(owner);
              returned->pool->free_.push_back(returned);
            },
            buffer};
  }

 private:
  struct Buffer {
    BufferPool* pool;
  };
  std::size_t size_;
  std::vector<Buffer*> free_;
};

struct Result {
  double ns_per_operation;
  double mib_per_second;
};

Result result(std::size_t operations, std::size_t size, double elapsed) {
  return {elapsed * 1e9 / static_cast<double>(operations),
          static_cast<double>(operations * size) / elapsed / 1048576.0};
}

Result write_round(Rig& rig, std::size_t size, bool owned, double seconds) {
  const peer::Bytes reused = peer::pattern(size, 5);
  BufferPool pool(size);
  std::size_t operations = 0;
  const auto start = Clock::now();
  double elapsed = 0;
  do {
    for (unsigned turn = 0; turn < 8; ++turn) {
      for (const snitun::ChannelId id : rig.sink.channels) {
        if (owned) {
          rig.session.write_owned(id, pool.take());
        } else {
          rig.session.write(id, reused);
        }
      }
      rig.flush();
      operations += rig.sink.channels.size();
    }
    elapsed = duration<double>(Clock::now() - start).count();
  } while (elapsed < seconds);
  if (rig.sink.failed) std::abort();
  return result(operations, size, elapsed);
}

Result feed_round(Rig& rig, std::size_t size, double seconds) {
  const peer::Bytes payload = peer::pattern(size, 6);
  const std::size_t frames_per_read = std::max<std::size_t>(1, 262144 / (size + 32));
  const std::size_t channel_count = rig.sink.channels.size();
  std::size_t operations = 0;
  std::size_t next = 0;
  double elapsed = 0;
  do {
    // The session decrypts in place and the cipher stream moves on, so every
    // read needs new bytes from the server's side.
    peer::Bytes wire;
    wire.reserve(frames_per_read * (size + 32));
    for (std::size_t i = 0; i < frames_per_read; ++i) {
      peer::append(wire, rig.server.data(peer::make_id(static_cast<unsigned>(next)), payload));
      next = (next + 1) % channel_count;
    }
    const auto start = Clock::now();
    rig.session.feed(wire, start);
    elapsed += duration<double>(Clock::now() - start).count();
    operations += frames_per_read;
  } while (elapsed < seconds);
  if (rig.sink.failed || rig.sink.received == 0) std::abort();
  return result(operations, size, elapsed);
}

template <typename Round>
void report(const std::string& name, unsigned channels, unsigned rounds, bool with_rate, Round round) {
  Rig rig(channels);
  std::vector<Result> results;
  for (unsigned i = 0; i < rounds; ++i) results.push_back(round(rig));
  std::sort(results.begin(), results.end(),
            [](const Result& a, const Result& b) { return a.ns_per_operation < b.ns_per_operation; });
  const Result& median = results[results.size() / 2];
  std::printf("%-24s %8.0f ns  (%.0f to %.0f)", (name + "/" + std::to_string(channels)).c_str(),
              median.ns_per_operation, results.front().ns_per_operation, results.back().ns_per_operation);
  if (with_rate) std::printf("  %7.0f MiB/s", median.mib_per_second);
  std::printf("\n");
}

}  // namespace

int main(int argc, char** argv) {
  const bool quick = argc > 1 && std::strcmp(argv[1], "--quick") == 0;
  const unsigned rounds = quick ? 1 : 7;
  const double seconds = quick ? 0.02 : 0.2;

  // The sizes that show how the cost grows with the number of open channels;
  // the other two run with eight channels only.
  const auto channel_counts = [](std::size_t size) {
    return size == 16384 || size == 256 ? std::vector<unsigned>{1, 8, 100, 1000} : std::vector<unsigned>{8};
  };

  std::printf("%-24s %11s  %s\n", "case", "median", "(fastest to slowest round)");
  for (const std::size_t size : {std::size_t{65536}, std::size_t{16384}, std::size_t{1024}, std::size_t{256}}) {
    const std::string label = std::to_string(size);
    for (const unsigned channels : channel_counts(size)) {
      report("write/copy/" + label, channels, rounds, true,
             [&](Rig& rig) { return write_round(rig, size, false, seconds); });
      report("write/owned/" + label, channels, rounds, false,
             [&](Rig& rig) { return write_round(rig, size, true, seconds); });
    }
  }
  for (const std::size_t size : {std::size_t{16384}, std::size_t{256}}) {
    for (const unsigned channels : channel_counts(size)) {
      report("feed/" + std::to_string(size), channels, rounds, false,
             [&](Rig& rig) { return feed_round(rig, size, seconds / 10); });
    }
  }
  return 0;
}
