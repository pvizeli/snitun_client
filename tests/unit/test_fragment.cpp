// SPDX-License-Identifier: MPL-2.0
// One server byte stream, fed in different fragmentations, must produce the
// same events, the same payload and the same answers.
#include <algorithm>
#include <random>
#include <utility>

#include "harness.hpp"

using harness::Harness;
using peer::Bytes;
using peer::make_id;
using namespace std::chrono_literals;

namespace {

struct Script {
  Bytes challenge;
  Bytes frames;
  std::vector<peer::Id> open_at_end;
};

Script make_script(unsigned version, unsigned seed) {
  std::mt19937 rng(seed);
  const auto pick = [&](unsigned limit) { return static_cast<unsigned>(rng() % limit); };
  peer::Server server(harness::test_key(), harness::test_iv(), version);
  Script script;
  script.challenge = server.challenge();

  std::vector<unsigned> open;
  unsigned next = 1;
  unsigned pings = 0;
  for (int step = 0; step < 300; ++step) {
    const unsigned kind = pick(100);
    if (kind < 12 || open.empty()) {
      const unsigned n = next++;
      snitun::Address address;
      if (version == 2 && pick(2) == 0) {
        address.family = snitun::Address::Family::v6;
        for (std::uint8_t& b : address.bytes) b = static_cast<std::uint8_t>(1 + pick(250));
      } else {
        // Every tenth caller is one the access list refuses.
        address.bytes = {static_cast<std::uint8_t>(n % 10 == 0 ? 10 : 198), 51, 100,
                         static_cast<std::uint8_t>(1 + n % 200)};
      }
      peer::append(script.frames, server.open(make_id(n), address));
      open.push_back(n);
    } else if (kind < 80) {
      const unsigned n = open[pick(static_cast<unsigned>(open.size()))];
      const unsigned shape = pick(60);
      const std::size_t size = shape == 0 ? 70'000 + pick(5000) : shape < 15 ? 1 + pick(40) : 1 + pick(1500);
      peer::append(script.frames, server.data(make_id(n), peer::pattern(size, static_cast<unsigned>(step))));
    } else if (kind < 86) {
      const std::size_t at = pick(static_cast<unsigned>(open.size()));
      peer::append(script.frames, server.close(make_id(open[at])));
      open.erase(open.begin() + static_cast<std::ptrdiff_t>(at));
    } else if (kind < 90 && pings < 10) {
      peer::append(script.frames, server.ping(make_id(5000 + pings++)));
    } else if (kind < 95) {
      const unsigned n = open[pick(static_cast<unsigned>(open.size()))];
      peer::append(script.frames, pick(2) == 0 ? server.pause(make_id(n)) : server.resume(make_id(n)));
    } else {
      // Frames for a channel that does not exist.
      peer::append(script.frames, server.data(make_id(9000 + pick(50)), peer::pattern(1 + pick(500))));
    }
  }
  // Leave nothing paused, so every echo can be written.
  for (const unsigned n : open) {
    peer::append(script.frames, server.resume(make_id(n)));
    script.open_at_end.push_back(make_id(n));
  }
  return script;
}

struct Outcome {
  std::vector<std::string> log;
  std::map<std::uint64_t, Bytes> received;
  std::map<peer::Id, Bytes> echoed;
  std::vector<peer::Id> pongs;
  std::vector<peer::Id> closes;
  snitun::Stats stats;

  bool operator==(const Outcome& other) const {
    return log == other.log && received == other.received && echoed == other.echoed && pongs == other.pongs &&
           closes == other.closes && stats.bytes_received == other.stats.bytes_received &&
           stats.channels_opened == other.stats.channels_opened &&
           stats.channels_refused == other.stats.channels_refused &&
           stats.channels_declined == other.stats.channels_declined && stats.channels_open == other.stats.channels_open;
  }
};

// `next_size` returns how many bytes the next read delivers.
template <typename NextSize>
Outcome replay(unsigned version, const Script& script, NextSize next_size) {
  // The whole-stream replay queues every echo before the first write.
  snitun::SessionConfig config;
  config.budgets.channel_output_high = config.budgets.channel_output_limit = std::size_t{1} << 30;
  config.budgets.output_high = std::size_t{1} << 30;
  Harness h(version, config);
  snitun::Network ten;
  ten.address.bytes = {10, 0, 0, 0};
  ten.prefix_length = 8;
  h.session->set_access_list(snitun::AccessList{snitun::AccessList::Action::block, {ten}});
  h.data_hook = [&](snitun::ChannelId id, std::span<const std::byte> data) { CHECK(h.session->write(id, data)); };

  REQUIRE(!h.session->start(h.now + 30s));
  h.take();
  h.session->batch_written(h.now);
  bool answered = false;
  const auto drain = [&] {
    while (h.session->wants_write()) {
      const Bytes bytes = h.take();
      if (bytes.empty()) break;
      if (std::exchange(answered, true)) {
        h.server.absorb(bytes);
      } else {
        h.server.answer_matches(bytes);  // advances the decoder past the answer
      }
      h.session->batch_written(h.now);
    }
  };
  const auto feed_all = [&](Bytes stream) {
    std::size_t at = 0;
    while (at < stream.size()) {
      const std::size_t size = std::min<std::size_t>(std::max<std::size_t>(1, next_size()), stream.size() - at);
      h.session->feed(std::span(stream).subspan(at, size), h.now);
      at += size;
      drain();
    }
  };
  feed_all(script.challenge);
  feed_all(script.frames);
  CHECK(!h.end);

  Outcome outcome;
  outcome.log = h.log;
  outcome.received = h.received;
  outcome.stats = h.session->stats();
  for (const peer::Frame& frame : h.server.frames) {
    if (frame.type == peer::type_data) {
      // What a channel echoed before the server closed it depends on when the
      // driver wrote, so only channels that stay open are compared.
      if (std::find(script.open_at_end.begin(), script.open_at_end.end(), frame.id) != script.open_at_end.end()) {
        peer::append(outcome.echoed[frame.id], frame.payload);
      }
    } else if (frame.type == peer::type_ping) {
      outcome.pongs.push_back(frame.id);
    } else {
      CHECK(frame.type == peer::type_close);
      outcome.closes.push_back(frame.id);
    }
  }
  std::sort(outcome.closes.begin(), outcome.closes.end());
  return outcome;
}

void check_version(unsigned version) {
  for (unsigned seed = 1; seed <= 2; ++seed) {
    const Script script = make_script(version, seed * 100 + version);
    const Outcome whole = replay(version, script, [] { return std::size_t{1} << 30; });
    CHECK(whole.stats.channels_opened > 10);
    CHECK(whole.stats.channels_refused > 0);
    CHECK(whole.stats.bytes_received > 50'000);
    CHECK(!whole.echoed.empty());
    for (const auto& [wire, bytes] : whole.echoed) CHECK(!bytes.empty());
    CHECK(whole.pongs.size() >= 3);

    // Every byte boundary, including inside a header, inside the address of a
    // v2 New and between two frames.
    CHECK(replay(version, script, [] { return std::size_t{1}; }) == whole);
    for (const unsigned limit : {7u, 33u, 100u, 5000u, 100'000u}) {
      std::mt19937 rng(seed * 7919 + limit);
      CHECK(replay(version, script, [&] { return std::size_t{1} + rng() % limit; }) == whole);
    }
    // Fixed sizes that walk a boundary through the 32-byte units.
    for (const std::size_t fixed : {std::size_t{31}, std::size_t{32}, std::size_t{33}, std::size_t{48}}) {
      CHECK(replay(version, script, [=] { return fixed; }) == whole);
    }
  }
}

}  // namespace

TEST(fragmentation_v0) { check_version(0); }
TEST(fragmentation_v1) { check_version(1); }
TEST(fragmentation_v2) { check_version(2); }

CHECK_MAIN()
