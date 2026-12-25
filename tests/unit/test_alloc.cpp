// SPDX-License-Identifier: MPL-2.0
// The data path must not allocate: every allocation in this program is counted
// and the count must not move while payload flows in both directions.
#include <atomic>
#include <cstdlib>
#include <new>

#include "harness.hpp"

namespace {
std::atomic<std::size_t> allocations{0};
}

// GCC sees through the replaced operators and reports malloc/free as a
// mismatch with new/delete; here they are the same allocator by construction.
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wmismatched-new-delete"
#endif

void* operator new(std::size_t size) {
  allocations.fetch_add(1, std::memory_order_relaxed);
  if (void* p = std::malloc(size == 0 ? 1 : size)) return p;
  throw std::bad_alloc();
}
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
    const int rounds = 40;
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

    run(0, 10);  // warm-up: block pool, rings, vectors reach their size
    const std::size_t before = allocations.load();
    run(10, rounds);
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
// 4 MiB of free blocks per size: 1024 small ones, 64 large ones.
TEST(data_path_does_not_allocate_with_many_channels) {
  echo_without_allocation(1000, 200, false);
  echo_without_allocation(1000, 200, true);
  echo_without_allocation(60, 8192, false);
}

CHECK_MAIN()
