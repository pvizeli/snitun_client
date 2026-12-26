// SPDX-License-Identifier: MPL-2.0
// The data path must not allocate: every allocation in this program is counted
// and the count must not move while payload flows in both directions.
#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <new>

#include "harness.hpp"

namespace {
std::atomic<std::size_t> allocations{0};
// Allocations that still succeed; after that every one fails. Negative: all succeed.
std::atomic<long> allowed{-1};

void* allocate(std::size_t size) noexcept {
  allocations.fetch_add(1, std::memory_order_relaxed);
  if (allowed.load() == 0) return nullptr;
  if (allowed.load() > 0) allowed.fetch_sub(1);
  return std::malloc(size == 0 ? 1 : size);
}
}  // namespace

// GCC sees through the replaced operators and reports malloc/free as a
// mismatch with new/delete; here they are the same allocator by construction.
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wmismatched-new-delete"
#endif

void* operator new(std::size_t size) {
  if (void* p = allocate(size)) return p;
  throw std::bad_alloc();
}
void* operator new(std::size_t size, const std::nothrow_t&) noexcept { return allocate(size); }
void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }

using peer::Bytes;
using peer::make_id;
using namespace std::chrono_literals;

namespace {

struct Echo final : snitun::SessionEvents {
  snitun::Session* session = nullptr;
  std::size_t received = 0;
  bool owned = false;
  void on_established() noexcept override {}
  bool on_channel(snitun::ChannelId, const snitun::Address&) noexcept override { return true; }
  void on_data(snitun::ChannelId id, std::span<const std::byte> data) noexcept override {
    received += data.size();
    if (owned) {
      // The read buffer outlives the batch in this test, so it can be lent.
      session->write_owned(id, snitun::OwnedBuffer{data.data(), data.size(), nullptr, nullptr});
    } else {
      session->write(id, data);
    }
  }
  void on_writable(snitun::ChannelId, bool) noexcept override {}
  void on_close(snitun::ChannelId, std::error_code) noexcept override {}
  void on_end(std::error_code) noexcept override {}
};

}  // namespace

void echo_without_allocation(unsigned channels, std::size_t frame_size, bool owned) {
  {
    peer::Server server(harness::test_key(), harness::test_iv(), 2);
    Echo echo;
    echo.owned = owned;
    snitun::Session session({}, harness::credentials(2), snitun::evp_crypto(), echo);
    echo.session = &session;
    snitun::TimePoint now = snitun::TimePoint{} + 1h;

    REQUIRE(!session.start(now + 30s));
    session.next_batch(now);
    session.batch_written(now);
    Bytes challenge = server.challenge();
    session.feed(challenge, now);
    session.next_batch(now);
    session.batch_written(now);
    REQUIRE(session.established());

    Bytes opens;
    for (unsigned n = 0; n < channels; ++n) peer::append(opens, server.open4(make_id(n)));
    session.feed(opens, now);

    // One read's worth of frames per round, built before counting starts.
    // Fewer rounds for large loads, to keep the test's own memory small.
    const std::size_t round_bytes = static_cast<std::size_t>(channels) * frame_size;
    const int rounds = static_cast<int>(std::clamp<std::size_t>(64u * 1024 * 1024 / round_bytes, 6, 40));
    std::vector<Bytes> reads;
    for (int round = 0; round < rounds; ++round) {
      Bytes read;
      for (unsigned n = 0; n < channels; ++n) {
        peer::append(read, server.data(make_id(n), peer::pattern(frame_size, n)));
      }
      reads.push_back(std::move(read));
    }
    const auto run = [&](int from, int to) {
      for (int round = from; round < to; ++round) {
        session.feed(reads[static_cast<std::size_t>(round)], now);
        while (session.wants_write()) {
          if (session.next_batch(now).empty()) break;
          session.batch_written(now);
        }
      }
    };

    const int warm_up = rounds / 4;  // block pool, rings, vectors reach their size
    run(0, warm_up);
    const std::size_t before = allocations.load();
    run(warm_up, rounds);
    const std::size_t after = allocations.load();
    CHECK(after == before);
    CHECK(echo.received == static_cast<std::size_t>(rounds) * channels * frame_size);
    CHECK(session.stats().bytes_sent == echo.received);
  }
}

TEST(data_path_does_not_allocate) {
  for (const std::size_t frame_size : {std::size_t{200}, std::size_t{8192}, std::size_t{60'000}}) {
    echo_without_allocation(8, frame_size, false);
    echo_without_allocation(8, frame_size, true);
  }
}

// Every channel has a block queued at the same time. The session keeps up to
// 1024 free blocks of 4 KiB and of 16 KiB, and 64 of 64 KiB.
TEST(data_path_does_not_allocate_with_many_channels) {
  echo_without_allocation(1000, 200, false);
  echo_without_allocation(1000, 200, true);
  echo_without_allocation(1000, 16384, false);  // the size of a TLS record
  echo_without_allocation(60, 65536, false);
}

// Opening, refusing and closing channels uses what the constructor reserved.
TEST(channel_bookkeeping_does_not_allocate) {
  peer::Server server(harness::test_key(), harness::test_iv(), 2);
  Echo echo;
  snitun::Session session({}, harness::credentials(2), snitun::evp_crypto(), echo);
  echo.session = &session;
  snitun::TimePoint now = snitun::TimePoint{} + 1h;
  REQUIRE(!session.start(now + 30s));
  session.next_batch(now);
  session.batch_written(now);
  Bytes challenge = server.challenge();
  session.feed(challenge, now);
  session.next_batch(now);
  session.batch_written(now);
  REQUIRE(session.established());

  // Two rounds of: fill the table, refuse more callers than the limit, close all.
  std::vector<Bytes> reads;
  for (unsigned round = 0; round < 2; ++round) {
    Bytes opens;
    for (unsigned n = 0; n < 1024; ++n) peer::append(opens, server.open4(make_id(round * 10'000 + n)));
    for (unsigned n = 0; n < 1500; ++n) peer::append(opens, server.open4(make_id(round * 10'000 + 5000 + n)));
    reads.push_back(std::move(opens));
    Bytes closes;
    for (unsigned n = 0; n < 1024; ++n) peer::append(closes, server.close(make_id(round * 10'000 + n)));
    reads.push_back(std::move(closes));
  }
  const std::size_t before = allocations.load();
  for (Bytes& read : reads) {
    session.feed(read, now);
    while (session.wants_write()) {
      if (session.next_batch(now).empty()) break;
      session.batch_written(now);
    }
  }
  CHECK(allocations.load() == before);
  CHECK(session.stats().channels_opened == 2048);
  CHECK(session.stats().channels_refused == 3000);
  CHECK(session.stats().channels_open == 0);
  session.stop();
  CHECK(allocations.load() == before);
}

// A write that cannot get its memory is not queued, not even in part, and
// costs that channel only.
TEST(allocation_failure_closes_the_channel_and_nothing_else) {
  // `successes`: allocations that still work inside the failing write.
  for (const long successes : {0L, 1L}) {
    harness::Harness h(1);
    h.handshake();
    const auto copied = h.open(1);
    const auto owned = h.open(2);
    const auto healthy = h.open(3);
    harness::Owned buffer(peer::pattern(5000));
    const Bytes big = peer::pattern(200'000);  // four blocks

    allowed = successes;
    const bool copy_taken = h.session->write(copied, big);
    allowed = 0;
    const bool owned_taken = h.session->write_owned(owned, buffer.buffer());
    allowed = -1;

    CHECK(!copy_taken);
    CHECK(!owned_taken);
    CHECK(buffer.released == 1);
    CHECK(!h.session->write(copied, peer::pattern(10)));  // the channel is closing
    CHECK(h.session->write(healthy, big));
    h.flush();
    CHECK(!h.end);
    CHECK(h.closed.size() == 2);
    CHECK(h.closed[harness::Harness::key(copied)] == std::errc::not_enough_memory);
    CHECK(h.closed[harness::Harness::key(owned)] == std::errc::not_enough_memory);
    CHECK(h.sent_data(1).empty());
    CHECK(h.sent_data(2).empty());
    CHECK(h.sent_data(3) == big);
    CHECK(h.session->stats().bytes_sent == big.size());
  }
}

CHECK_MAIN()
