// SPDX-License-Identifier: MPL-2.0
#include <algorithm>
#include <array>
#include <cstring>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>

#include "harness.hpp"
#include "session/internal.hpp"
#include "snitun/version.hpp"

using harness::Harness;
using peer::Bytes;
using peer::make_id;
using snitun::errc;
using namespace std::chrono_literals;

namespace {

Bytes from_hex(std::string_view hex) {
  Bytes out(hex.size() / 2);
  for (std::size_t i = 0; i < out.size(); ++i) {
    out[i] = static_cast<std::byte>(std::stoi(std::string(hex.substr(i * 2, 2)), nullptr, 16));
  }
  return out;
}

bool ended_with(const Harness& h, errc code) { return h.end && *h.end == code; }

snitun::SessionConfig small_budgets() {
  snitun::SessionConfig config;
  config.budgets.channel_output_high = 8000;
  config.budgets.channel_output_low = 2000;
  config.budgets.channel_output_limit = 20000;
  config.budgets.output_high = 30000;
  config.budgets.output_low = 10000;
  config.budgets.channel_input_limit = 5000;
  config.budgets.input_limit = 12000;
  return config;
}

}  // namespace

// --- crypto and handshake ------------------------------------------------------

// Vectors from Python `cryptography`, generated for this repository.
TEST(cbc_stream_chains_across_calls) {
  const snitun::Crypto& crypto = snitun::evp_crypto();
  const Bytes key = harness::test_key();
  const Bytes iv = harness::test_iv();
  const char* expected[] = {
      "ce9bc398bd17e9b3e3004c2a49f2b6563a715c4bd5dea1d8c55ee45bff07609a",
      "0f25ed3c90f26247535f5886b19654d706ea3b059efa23c1b9ca14da506ad41a",
      "01d5f69c23fa10ed88a7d8f015deb550",
      "3733a14e72e7a8571c0daef4fe6b7b7bd2f359c085f980c1cfe91dcf1e523bd311a5098db7d81fd4e0c0ebcf7da5f778",
  };
  const std::size_t sizes[] = {32, 32, 16, 48};
  void* encryptor = crypto.cipher_new(nullptr, true, key.data(), iv.data());
  void* decryptor = crypto.cipher_new(nullptr, false, key.data(), iv.data());
  REQUIRE(encryptor != nullptr && decryptor != nullptr);
  for (std::size_t n = 0; n < 4; ++n) {
    Bytes plain(sizes[n]);
    for (std::size_t i = 0; i < plain.size(); ++i) plain[i] = static_cast<std::byte>((i * 5 + n * 31) & 0xFF);
    Bytes work = plain;
    CHECK(crypto.cipher_update(nullptr, encryptor, work.data(), work.size()));
    CHECK(work == from_hex(expected[n]));
    CHECK(crypto.cipher_update(nullptr, decryptor, work.data(), work.size()));
    CHECK(work == plain);
  }
  crypto.cipher_free(nullptr, encryptor);
  crypto.cipher_free(nullptr, decryptor);

  Bytes first(32);
  for (std::size_t i = 0; i < first.size(); ++i) first[i] = static_cast<std::byte>((i * 5) & 0xFF);
  Bytes digest(32);
  CHECK(crypto.sha256(nullptr, first.data(), first.size(), digest.data()));
  CHECK(digest == from_hex("d58b4e216fc409f375bc80d104087e0eb41a000c94a24acf6fc003d364484dbf"));
}

TEST(handshake_sends_token_alone_then_the_answer) {
  Harness h(1);
  CHECK(!h.session->wants_write());
  REQUIRE(!h.session->start(h.now + 30s));
  CHECK(h.session->wants_write());
  CHECK(h.take() == harness::test_token());
  CHECK(h.last_buffers == 1);
  CHECK(h.take().empty());  // one batch at a time
  h.session->batch_written(h.now);
  CHECK(!h.session->wants_write());  // nothing until the challenge arrives

  h.feed(h.server.challenge());
  CHECK(!h.session->established());
  const Bytes answer = h.take();
  CHECK(h.server.answer_matches(answer));
  CHECK(!h.session->established());
  h.session->batch_written(h.now);
  CHECK(h.session->established());
  CHECK(h.log == std::vector<std::string>{"established"});
}

TEST(challenge_may_arrive_before_the_token_write_completes) {
  Harness h(2);
  REQUIRE(!h.session->start(h.now + 30s));
  h.take();
  h.feed(h.server.challenge());
  CHECK(!h.session->wants_write());
  h.session->batch_written(h.now);
  CHECK(h.server.answer_matches(h.take()));
}

TEST(frame_right_after_the_answer_was_handed_out_establishes) {
  Harness h(1);
  REQUIRE(!h.session->start(h.now + 30s));
  h.take();
  h.session->batch_written(h.now);
  h.feed(h.server.challenge());
  h.take();  // answer in flight, completion not yet reported
  h.feed(h.server.open4(make_id(1)));
  CHECK(h.log == (std::vector<std::string>{"established", "channel 0"}));
  h.session->batch_written(h.now);
  CHECK(h.log.size() == 2);
}

TEST(frame_before_the_answer_is_a_protocol_error) {
  Harness h(1);
  REQUIRE(!h.session->start(h.now + 30s));
  h.take();
  h.session->batch_written(h.now);
  Bytes input = h.server.challenge();
  peer::append(input, h.server.open4(make_id(1)));
  h.feed(input);
  CHECK(ended_with(h, errc::protocol_error));
  CHECK(h.channels.empty());
}

TEST(validate_checks_credentials_before_connecting) {
  CHECK(!snitun::Session::validate(harness::credentials(2)));

  snitun::Credentials c = harness::credentials(3);
  CHECK(snitun::Session::validate(c) == errc::unsupported_version);

  c = harness::credentials(1);
  Bytes token = harness::test_token();
  token[0] = std::byte{0x16};
  c.token = snitun::Secret(token);
  CHECK(snitun::Session::validate(c) == errc::token_invalid);

  c = harness::credentials(1);
  c.token = snitun::Secret(harness::test_token(2049));
  CHECK(snitun::Session::validate(c) == errc::token_invalid);
  c.token = snitun::Secret(harness::test_token(2048));
  CHECK(!snitun::Session::validate(c));

  c = harness::credentials(1);
  c.aes_key = snitun::Secret(peer::pattern(31));
  CHECK(snitun::Session::validate(c) == errc::token_invalid);
  c = harness::credentials(1);
  c.aes_iv = snitun::Secret(peer::pattern(15));
  CHECK(snitun::Session::validate(c) == errc::token_invalid);

  Harness h(1);
  h.session =
      std::make_unique<snitun::Session>(snitun::SessionConfig{}, harness::credentials(9), snitun::evp_crypto(), h);
  CHECK(h.session->start(h.now + 1s) == errc::unsupported_version);
  CHECK(!h.session->wants_write());
}

TEST(handshake_deadline_and_transport_loss) {
  {
    Harness h(1);
    REQUIRE(!h.session->start(h.now + 30s));
    CHECK(h.session->next_deadline() == h.now + 30s);
    h.advance(29s);
    CHECK(!h.end);
    h.advance(1s);
    CHECK(ended_with(h, errc::connect_timeout));
    CHECK(!h.session->next_deadline());
  }
  {
    Harness h(1);
    REQUIRE(!h.session->start(h.now + 30s));
    h.take();
    h.session->transport_closed();
    CHECK(ended_with(h, errc::handshake_closed));
    h.session->batch_written(h.now);  // late completion of the token write
    CHECK(h.log == std::vector<std::string>{"end 6"});
  }
  {
    Harness h(1);
    h.handshake();
    h.open(1);
    h.session->transport_closed();
    CHECK(h.log == (std::vector<std::string>{"channel 0", "close 0 7", "end 7"}));
  }
}

// --- New ---------------------------------------------------------------------

TEST(new_carries_the_caller_address_per_version) {
  for (unsigned version = 0; version <= 2; ++version) {
    Harness h(version);
    h.handshake();
    h.feed(h.server.open4(make_id(1), 198, 51, 100, 7));
    REQUIRE(h.addresses.size() == 1);
    CHECK(h.addresses[0].family == snitun::Address::Family::v4);
    CHECK(h.addresses[0].bytes[0] == 198 && h.addresses[0].bytes[3] == 7);
    CHECK(h.session->remote_address(h.channels[0]) == h.addresses[0]);
    CHECK(h.session->stats().channels_open == 1);
  }
  Harness h(2);
  h.handshake();
  snitun::Address v6;
  v6.family = snitun::Address::Family::v6;
  for (std::size_t i = 0; i < 16; ++i) v6.bytes[i] = static_cast<std::uint8_t>(0x20 + i);
  h.feed(h.server.open(make_id(1), v6));
  REQUIRE(h.addresses.size() == 1);
  CHECK(h.addresses[0] == v6);
  // The stream stays in step after the address unit.
  h.feed(h.server.data(make_id(1), peer::to_bytes("hello")));
  CHECK(h.received[Harness::key(h.channels[0])] == peer::to_bytes("hello"));
}

TEST(malformed_new_ends_the_connection) {
  const Bytes four = peer::to_bytes("4\x0A\x00\x00\x01");
  {  // v1: family marker other than 4
    Harness h(1);
    h.handshake();
    h.feed(h.server.raw(make_id(1), peer::type_new, 0, peer::to_bytes("6\x0A\x00\x00\x01"), {}));
    CHECK(ended_with(h, errc::protocol_error));
  }
  {  // v1: New with payload
    Harness h(1);
    h.handshake();
    h.feed(h.server.raw(make_id(1), peer::type_new, 16, four, peer::pattern(16)));
    CHECK(ended_with(h, errc::protocol_error));
  }
  {  // v2: no address
    Harness h(2);
    h.handshake();
    h.feed(h.server.raw(make_id(1), peer::type_new, 0, four, {}));
    CHECK(ended_with(h, errc::protocol_error));
  }
  {  // v2: a length that is not one or two blocks
    Harness h(2);
    h.handshake();
    h.feed(h.server.raw(make_id(1), peer::type_new, 48, {}, peer::pattern(48), true));
    CHECK(ended_with(h, errc::protocol_error));
  }
  {  // v2: IPv4 marker with the IPv6 length
    Harness h(2);
    h.handshake();
    Bytes unit = peer::pattern(32);
    unit[0] = std::byte{'4'};
    h.feed(h.server.raw(make_id(1), peer::type_new, 32, {}, unit, true));
    CHECK(ended_with(h, errc::protocol_error));
  }
  {  // v2: IPv6 marker with the IPv4 length
    Harness h(2);
    h.handshake();
    Bytes unit = peer::pattern(16);
    unit[0] = std::byte{'6'};
    h.feed(h.server.raw(make_id(1), peer::type_new, 16, {}, unit, true));
    CHECK(ended_with(h, errc::protocol_error));
  }
  {  // v2: unknown marker
    Harness h(2);
    h.handshake();
    Bytes unit = peer::pattern(16);
    unit[0] = std::byte{'x'};
    h.feed(h.server.raw(make_id(1), peer::type_new, 16, {}, unit, true));
    CHECK(ended_with(h, errc::protocol_error));
  }
}

TEST(second_new_for_a_live_id_ends_the_connection) {
  Harness h(1);
  h.handshake();
  h.open(1);
  h.feed(h.server.open4(make_id(1)));
  CHECK(ended_with(h, errc::protocol_error));
  CHECK(h.log == (std::vector<std::string>{"channel 0", "close 0 9", "end 9"}));

  // Also while our own Close for that ID is not yet written.
  Harness g(1);
  g.handshake();
  const auto id = g.open(1);
  g.session->abort(id);
  g.feed(g.server.open4(make_id(1)));
  CHECK(ended_with(g, errc::protocol_error));
}

TEST(unspecified_address_is_refused_with_close) {
  Harness h(1);
  h.handshake();
  h.feed(h.server.open4(make_id(1), 0, 0, 0, 0));
  CHECK(h.channels.empty());
  h.flush();
  const auto closes = h.frames(peer::type_close);
  REQUIRE(closes.size() == 1);
  CHECK(closes[0].id == make_id(1));
  CHECK(h.session->stats().channels_refused == 1);
  CHECK(h.session->stats().channels_open == 0);
}

TEST(access_list_decides_before_the_driver_is_asked) {
  snitun::Network ten;
  ten.address.bytes = {10, 0, 0, 0};
  ten.prefix_length = 8;
  snitun::Network host6;
  host6.address.family = snitun::Address::Family::v6;
  host6.address.bytes[0] = 0x20;
  host6.address.bytes[15] = 1;
  host6.prefix_length = 128;

  CHECK(ten.contains(snitun::Address{snitun::Address::Family::v4, {10, 255, 3, 4}}));
  CHECK(!ten.contains(snitun::Address{snitun::Address::Family::v4, {11, 0, 0, 0}}));
  CHECK(!ten.contains(snitun::Address{snitun::Address::Family::v6, {10, 0, 0, 0}}));
  snitun::Network odd;
  odd.address.bytes = {192, 168, 128, 0};
  odd.prefix_length = 17;
  CHECK(odd.contains(snitun::Address{snitun::Address::Family::v4, {192, 168, 255, 1}}));
  CHECK(!odd.contains(snitun::Address{snitun::Address::Family::v4, {192, 168, 127, 1}}));
  odd.prefix_length = 33;
  CHECK(!odd.contains(odd.address));

  Harness h(2);
  h.handshake();
  h.session->set_access_list(snitun::AccessList{snitun::AccessList::Action::allow, {ten, host6}});
  h.feed(h.server.open4(make_id(1), 10, 1, 2, 3));
  CHECK(h.channels.size() == 1);
  h.feed(h.server.open4(make_id(2), 192, 0, 2, 1));
  CHECK(h.channels.size() == 1);
  h.feed(h.server.open(make_id(3), host6.address));
  CHECK(h.channels.size() == 2);

  h.session->set_access_list(snitun::AccessList{snitun::AccessList::Action::block, {ten}});
  h.feed(h.server.open4(make_id(4), 10, 1, 2, 3));
  CHECK(h.channels.size() == 2);
  h.feed(h.server.open4(make_id(5), 192, 0, 2, 1));
  CHECK(h.channels.size() == 3);

  // An empty allow list admits nobody; no list admits everybody.
  h.session->set_access_list(snitun::AccessList{});
  h.feed(h.server.open4(make_id(6), 192, 0, 2, 1));
  CHECK(h.channels.size() == 3);
  h.session->set_access_list(std::nullopt);
  h.feed(h.server.open4(make_id(7), 192, 0, 2, 1));
  CHECK(h.channels.size() == 4);

  h.flush();
  CHECK(h.frames(peer::type_close).size() == 3);
  CHECK(h.session->stats().channels_refused == 3);
  CHECK(h.session->stats().channels_opened == 4);
}

TEST(driver_refusal_sends_close_and_no_on_close) {
  Harness h(1);
  h.handshake();
  h.channel_hook = [](snitun::ChannelId) { return false; };
  h.feed(h.server.open4(make_id(1)));
  h.feed(h.server.data(make_id(1), peer::to_bytes("dropped")));
  h.flush();
  CHECK(h.frames(peer::type_close).size() == 1);
  CHECK(h.log == std::vector<std::string>{"channel 0"});
  CHECK(h.received.empty());
  CHECK(h.session->stats().channels_declined == 1);
  CHECK(h.session->stats().channels_refused == 0);
  CHECK(h.session->stats().channels_open == 0);
}

TEST(channel_limit_counts_closing_channels) {
  snitun::SessionConfig config;
  config.max_channels = 2;
  Harness h(1, config);
  h.handshake();
  const auto a = h.open(1);
  h.open(2);
  h.feed(h.server.open4(make_id(3)));
  CHECK(h.channels.size() == 2);

  h.session->abort(a);  // closing: still counts until its Close is written
  h.feed(h.server.open4(make_id(4)));
  CHECK(h.channels.size() == 2);
  h.flush();
  CHECK(h.frames(peer::type_close).size() == 3);
  h.feed(h.server.open4(make_id(5)));
  CHECK(h.channels.size() == 3);
  CHECK(h.channels[2].index == a.index);
  CHECK(h.channels[2].generation != a.generation);
}

TEST(mapped_ipv4_address_stands_for_the_ipv4_address) {
  snitun::Network ten;
  ten.address.bytes = {10, 0, 0, 0};
  ten.prefix_length = 8;
  snitun::Address mapped;
  mapped.family = snitun::Address::Family::v6;
  mapped.bytes = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 10, 1, 2, 3};
  CHECK(ten.contains(mapped));
  mapped.bytes[12] = 11;
  CHECK(!ten.contains(mapped));

  // A network written in the mapped form covers IPv4 callers too.
  snitun::Network mapped_ten;
  mapped_ten.address.family = snitun::Address::Family::v6;
  mapped_ten.address.bytes = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 10, 0, 0, 0};
  mapped_ten.prefix_length = 104;
  snitun::Address plain;
  plain.bytes = {10, 9, 9, 9};
  CHECK(mapped_ten.contains(plain));
  plain.bytes[0] = 11;
  CHECK(!mapped_ten.contains(plain));

  // An IPv6 network that is wider than the mapped range stays an IPv6 network.
  snitun::Network everything6;
  everything6.address.family = snitun::Address::Family::v6;
  plain.bytes = {10, 9, 9, 9};
  CHECK(!everything6.contains(plain));
}

TEST(access_list_with_an_impossible_prefix_admits_nobody) {
  snitun::Address ten;
  ten.bytes = {10, 0, 0, 0};
  CHECK(snitun::Network::make(ten, 32).has_value());
  CHECK(!snitun::Network::make(ten, 33).has_value());
  snitun::Address six;
  six.family = snitun::Address::Family::v6;
  CHECK(snitun::Network::make(six, 128).has_value());
  CHECK(!snitun::Network::make(six, 129).has_value());

  snitun::AccessList list;
  list.action = snitun::AccessList::Action::block;
  list.networks.push_back(*snitun::Network::make(ten, 8));
  snitun::Address other;
  other.bytes = {192, 0, 2, 1};
  CHECK(list.valid());
  CHECK(list.permits(other));
  list.networks[0].prefix_length = 33;  // a mistyped entry in a block list
  CHECK(!list.valid());
  CHECK(!list.permits(other));

  // The session keeps the list it has.
  Harness h(1);
  h.handshake();
  CHECK(h.session->set_access_list(snitun::AccessList{snitun::AccessList::Action::allow, {}}));
  CHECK(!h.session->set_access_list(list));
  h.feed(h.server.open4(make_id(1), 192, 0, 2, 1));
  CHECK(h.channels.empty());  // still the empty allow list
}

TEST(nothing_is_reported_for_a_channel_after_stop_inside_on_channel) {
  for (const bool accept : {true, false}) {
    Harness h(1, small_budgets());
    h.handshake();
    h.channel_hook = [&](snitun::ChannelId id) {
      CHECK(h.session->write(id, peer::pattern(9000)));  // above the high-water mark
      h.session->stop();
      return accept;
    };
    h.feed(h.server.open4(make_id(1)));
    CHECK(h.end == errc::stopped);
    CHECK(
        std::none_of(h.log.begin(), h.log.end(), [](const std::string& line) { return line.starts_with("writable"); }));
    // An accepted channel still gets its last call.
    CHECK(h.closed.size() == (accept ? 1u : 0u));
  }
}

TEST(feed_before_start_is_ignored) {
  static int updates;
  updates = 0;
  snitun::Crypto crypto = snitun::evp_crypto();
  crypto.cipher_update = [](void*, void* cipher, std::byte* data, std::size_t size) noexcept {
    ++updates;
    CHECK(cipher != nullptr);
    return cipher != nullptr && snitun::evp_crypto().cipher_update(nullptr, cipher, data, size);
  };
  {
    Harness h(1);
    snitun::Session session({}, harness::credentials(1), crypto, h);
    Bytes early = peer::pattern(100);
    session.feed(early, h.now);
    CHECK(updates == 0);
    CHECK(h.log.empty());
    CHECK(!session.ended());
    // The session is as new: the handshake works.
    REQUIRE(!session.start(h.now + 30s));
    CHECK(session.wants_write());
  }
  {  // a configuration that start() refused
    snitun::SessionConfig config;
    config.max_channels = 0;
    Harness h(1);
    snitun::Session session(config, harness::credentials(1), crypto, h);
    CHECK(session.start(h.now + 30s) == std::errc::invalid_argument);
    Bytes early = peer::pattern(100);
    session.feed(early, h.now);
    CHECK(updates == 0);
    CHECK(h.log.empty());
  }
}

TEST(a_whole_read_of_blocked_callers_loses_no_refusal) {
  Harness h(1);
  h.handshake();
  snitun::AccessList list;
  list.action = snitun::AccessList::Action::block;
  snitun::Network network;
  network.address.bytes = {10, 0, 0, 0};
  network.prefix_length = 8;
  list.networks.push_back(network);
  h.session->set_access_list(list);
  // As many New frames as fit a read of 256 KiB.
  Bytes burst;
  unsigned count = 0;
  for (;; ++count) {
    const Bytes frame = h.server.open4(make_id(1000 + count), 10, 0, 0, 1);
    if (burst.size() + frame.size() > 256 * 1024) break;
    peer::append(burst, frame);
  }
  CHECK(count > 5000);
  h.feed(burst);
  CHECK(!h.end);
  CHECK(h.session->stats().channels_refused == count);
  CHECK(h.session->stats().refusals_dropped == 0);
  h.flush();
  CHECK(h.frames(peer::type_close).size() == count);
}

TEST(burst_of_refused_callers_does_not_end_the_tunnel) {
  Harness h(1);
  h.handshake();
  const auto live = h.open(1);
  snitun::AccessList list;
  list.action = snitun::AccessList::Action::block;
  snitun::Network network;
  network.address.bytes = {10, 0, 0, 0};
  network.prefix_length = 8;
  list.networks.push_back(network);
  h.session->set_access_list(list);
  Bytes burst;
  for (unsigned i = 0; i < 8193; ++i) peer::append(burst, h.server.open4(make_id(1000 + i), 10, 0, 0, 1));
  h.feed(burst);
  CHECK(!h.end);
  CHECK(h.closed.empty());
  CHECK(h.session->stats().channels_refused == 8193);
  CHECK(h.session->stats().refusals_dropped == 1);
  CHECK(h.session->write(live, peer::pattern(10)));
  REQUIRE(h.step());  // one batch carries them all
  const auto closes = h.frames(peer::type_close);
  CHECK(closes.size() == 8192);
  // The oldest one was dropped.
  CHECK(std::none_of(closes.begin(), closes.end(), [](const peer::Frame& f) { return f.id == make_id(1000); }));
  CHECK(h.sent_data(1).size() == 10);
}

TEST(token_buffer_stays_valid_until_the_batch_is_written) {
  for (const bool eof : {false, true}) {
    Harness h(1);
    REQUIRE(!h.session->start(h.now + 30s));
    const auto batch = h.session->next_batch(h.now);
    REQUIRE(batch.size() == 1);
    if (eof) {
      h.session->transport_closed();
    } else {
      h.session->stop();
    }
    const auto* p = static_cast<const std::byte*>(batch[0].data);
    CHECK(Bytes(p, p + batch[0].size) == harness::test_token());  // what a pending write reads
    h.session->batch_written(h.now);
  }
}

TEST(channel_table_survives_churn) {
  // A small table, so that entries cluster and removals have to close gaps.
  snitun::SessionConfig config;
  config.max_channels = 8;
  Harness h(1, config);
  h.handshake();
  std::map<unsigned, snitun::ChannelId> open;
  std::uint32_t random = 12345;
  const auto next = [&random] { return random = random * 1664525u + 1013904223u, random >> 8; };
  for (int step = 0; step < 3000; ++step) {
    const unsigned n = next() % 40;
    if (open.contains(n)) {
      h.feed(h.server.close(make_id(n)));
      open.erase(n);
    } else if (open.size() < 8) {
      open[n] = h.open(n);
    }
    // Every open channel is found, and no closed one.
    const unsigned probe = next() % 40;
    const std::size_t calls = h.data_calls;
    h.feed(h.server.data(make_id(probe), peer::pattern(3)));
    CHECK(h.data_calls == calls + (open.contains(probe) ? 1 : 0));
    for (const auto& [id, handle] : open) {
      h.feed(h.server.data(make_id(id), peer::pattern(1)));
      CHECK(h.received[Harness::key(handle)].back() == peer::pattern(1)[0]);
    }
    CHECK(h.data_calls == calls + (open.contains(probe) ? 1 : 0) + open.size());
    h.flush();
  }
  CHECK(!h.end);
  CHECK(h.session->stats().channels_open == open.size());
}

TEST(channel_table_hash_uses_the_whole_id) {
  // 1000 IDs that share their first half, as a server could choose them.
  for (const std::uint64_t seed : {std::uint64_t{0}, std::uint64_t{0x1234'5678'9ABC'DEF0}}) {
    std::set<std::uint64_t> buckets;
    for (unsigned n = 0; n < 1000; ++n) {
      std::array<std::byte, 16> id;
      id.fill(std::byte{0x42});
      std::memcpy(id.data() + 8, &n, sizeof n);
      buckets.insert(snitun::hash_channel_id(id.data(), seed) % 2048);
    }
    CHECK(buckets.size() > 700);  // 2048 buckets, 1000 keys: about 790 if spread evenly
  }
  // Every part of the ID reaches the low bits, which choose the slot: 1024
  // IDs that differ in two neighbouring bytes only, at each position.
  for (const std::uint64_t seed : {std::uint64_t{0}, std::uint64_t{1}, std::uint64_t{0x1234'5678'9ABC'DEF0}}) {
    for (std::size_t position = 0; position + 1 < 16; ++position) {
      std::set<std::uint64_t> slots;
      for (unsigned n = 0; n < 1024; ++n) {
        std::array<std::byte, 16> id;
        id.fill(std::byte{0x42});
        id[position] = static_cast<std::byte>(n & 0xFF);
        id[position + 1] = static_cast<std::byte>(n >> 8);
        slots.insert(snitun::hash_channel_id(id.data(), seed) & 2047);
      }
      CHECK(slots.size() > 760);  // about 806 if spread evenly
    }
    // And the high bits, should a table ever use them.
    std::set<std::uint64_t> high;
    for (unsigned n = 0; n < 1024; ++n) {
      std::array<std::byte, 16> id{};
      id[0] = static_cast<std::byte>(n & 0xFF);
      id[1] = static_cast<std::byte>(n >> 8);
      high.insert(snitun::hash_channel_id(id.data(), seed) >> 53);
    }
    CHECK(high.size() > 700);
  }
  // The first half counts as before.
  std::array<std::byte, 16> a{};
  std::array<std::byte, 16> b{};
  b[0] = std::byte{1};
  CHECK(snitun::hash_channel_id(a.data(), 7) != snitun::hash_channel_id(b.data(), 7));
  CHECK(snitun::hash_channel_id(a.data(), 7) != snitun::hash_channel_id(a.data(), 8));
}

TEST(ping_with_an_unknown_word_is_answered) {
  Harness h(1);
  h.handshake();
  h.feed(h.server.ping(make_id(5), "PING"));
  h.feed(h.server.ping(make_id(6), "x"));
  CHECK(!h.end);
  h.flush();
  const auto pongs = h.frames(peer::type_ping);
  REQUIRE(pongs.size() == 2);
  CHECK(pongs[0].id == make_id(5));
  CHECK(pongs[1].id == make_id(6));
  CHECK(std::memcmp(pongs[1].extra.data(), "pong", 4) == 0);
}

// --- strict parsing ------------------------------------------------------------

TEST(undecodable_frames_end_the_connection) {
  struct Case {
    std::uint8_t type;
    std::uint32_t size;
  };
  const Case cases[] = {
      {0x03, 0},              // unknown type
      {0x00, 0},              // unknown type
      {0x10, 0},              // 16 decimal is not Pause (0x16)
      {peer::type_data, 0},   // empty Data
      {peer::type_close, 4},  // payload where none is allowed
      {peer::type_ping, 4},
      {peer::type_pause, 4},
      {peer::type_resume, 4},
      {peer::type_data, 4 * 1024 * 1024 + 1},  // above the frame limit
  };
  for (const Case& c : cases) {
    Harness h(1);
    h.handshake();
    h.open(1);
    h.feed(h.server.raw(make_id(1), c.type, c.size, peer::to_bytes("ping"), {}));
    CHECK(ended_with(h, errc::protocol_error));
  }
}

TEST(largest_allowed_data_frame_is_streamed) {
  Harness h(1);
  h.handshake();
  const auto id = h.open(1);
  const Bytes payload = peer::pattern(4 * 1024 * 1024);
  Bytes wire = h.server.data(make_id(1), payload);
  // In pieces, as a 64 KiB read buffer would deliver it.
  for (std::size_t at = 0; at < wire.size(); at += 65536) {
    const std::size_t size = std::min<std::size_t>(65536, wire.size() - at);
    h.session->feed(std::span(wire).subspan(at, size), h.now);
  }
  CHECK(h.received[Harness::key(id)] == payload);
  CHECK(h.data_calls == 65);
  CHECK(!h.end);
}

TEST(frames_for_unknown_channels_are_dropped) {
  Harness h(1);
  h.handshake();
  const auto id = h.open(1);
  Bytes input = h.server.data(make_id(7), peer::pattern(1000));
  peer::append(input, h.server.close(make_id(7)));
  peer::append(input, h.server.pause(make_id(7)));
  peer::append(input, h.server.resume(make_id(7)));
  peer::append(input, h.server.data(make_id(1), peer::to_bytes("after")));
  h.feed(input);
  CHECK(!h.end);
  CHECK(h.received.size() == 1);
  CHECK(h.received[Harness::key(id)] == peer::to_bytes("after"));
  CHECK(h.log == std::vector<std::string>{"channel 0"});
}

// --- keepalive -----------------------------------------------------------------

TEST(ping_is_answered_with_pong_on_the_same_id) {
  Harness h(1);
  h.handshake();
  h.feed(h.server.ping(make_id(42)));
  h.flush();
  const auto pings = h.frames(peer::type_ping);
  REQUIRE(pings.size() == 1);
  CHECK(pings[0].id == make_id(42));
  CHECK(std::memcmp(pings[0].extra.data(), "pong", 4) == 0);
  CHECK(pings[0].payload.empty());
}

TEST(more_than_16_unanswered_pings_end_the_connection) {
  Harness h(1);
  h.handshake();
  for (unsigned n = 0; n < 16; ++n) h.feed(h.server.ping(make_id(n)));
  CHECK(!h.end);
  h.flush();
  CHECK(h.frames(peer::type_ping).size() == 16);
  for (unsigned n = 0; n < 16; ++n) h.feed(h.server.ping(make_id(n)));
  CHECK(!h.end);
  h.feed(h.server.ping(make_id(99)));
  CHECK(ended_with(h, errc::protocol_error));
}

TEST(client_pings_every_50s_with_one_outstanding) {
  Harness h(1);
  h.handshake();
  CHECK(h.session->next_deadline() == h.now + 50s);
  h.advance(49s);
  CHECK(!h.session->wants_write());
  h.advance(1s);
  CHECK(h.session->wants_write());
  h.flush();
  auto pings = h.frames(peer::type_ping);
  REQUIRE(pings.size() == 1);
  CHECK(std::memcmp(pings[0].extra.data(), "ping", 4) == 0);
  CHECK(h.session->next_deadline() == h.now + 90s);

  // No second ping while the first is unanswered.
  h.advance(60s);
  CHECK(!h.session->wants_write());

  // Any pong counts; the channel ID is not compared.
  h.feed(h.server.ping(make_id(5), "pong"));
  CHECK(h.session->next_deadline() == h.now + 50s);
  h.advance(50s);
  h.flush();
  CHECK(h.frames(peer::type_ping).size() == 2);
  CHECK(!h.end);

  // A pong nobody asked for changes nothing.
  h.feed(h.server.ping(make_id(5), "pong"));
  h.feed(h.server.ping(make_id(5), "pong"));
  h.advance(50s);
  h.flush();
  CHECK(h.frames(peer::type_ping).size() == 3);
}

TEST(missing_pong_ends_the_connection_after_90s) {
  Harness h(1);
  h.handshake();
  h.open(1);
  h.advance(50s);
  h.flush();
  h.advance(89s);
  CHECK(!h.end);
  h.advance(1s);
  CHECK(ended_with(h, errc::ping_timeout));
  CHECK(h.log == (std::vector<std::string>{"channel 0", "close 0 8", "end 8"}));
}

TEST(write_without_progress_ends_the_connection_after_90s) {
  Harness h(1);
  h.handshake();
  const auto id = h.open(1);
  h.session->write(id, peer::pattern(100));
  CHECK(h.begin_write());  // in flight, never completes
  h.advance(50s);          // ping owed, cannot be handed out
  CHECK(!h.session->wants_write());
  h.advance(89s);
  CHECK(!h.end);
  h.advance(1s);
  CHECK(ended_with(h, errc::ping_timeout));
}

TEST(ping_deadline_restarts_when_the_ping_is_handed_out) {
  Harness h(1);
  h.handshake();
  const auto id = h.open(1);
  h.session->write(id, peer::pattern(100));
  h.begin_write();
  h.advance(50s);
  h.advance(60s);
  h.session->batch_written(h.now);  // the stuck write completes after all
  h.flush();                        // ping goes out now
  h.advance(89s);
  CHECK(!h.end);
  h.advance(1s);
  CHECK(ended_with(h, errc::ping_timeout));
}

TEST(server_ping_is_answered_ahead_of_queued_and_blocked_data) {
  Harness h(1, small_budgets());
  h.handshake();
  const auto busy = h.open(1);
  const auto paused = h.open(2);
  h.feed(h.server.pause(make_id(2)));
  h.session->write(paused, peer::pattern(9000));  // blocked by the peer's pause
  for (int i = 0; i < 3; ++i) h.session->write(busy, peer::pattern(6000));
  REQUIRE(h.begin_write());  // a data batch is being written
  h.feed(h.server.ping(make_id(77)));
  h.session->write(busy, peer::pattern(100));
  h.server.frames.clear();
  h.session->batch_written(h.now);
  REQUIRE(h.step());
  REQUIRE(!h.server.frames.empty());
  CHECK(h.server.frames[0].type == peer::type_ping);
  CHECK(h.server.frames[0].id == make_id(77));
  CHECK(std::memcmp(h.server.frames[0].extra.data(), "pong", 4) == 0);
}

TEST(server_ping_does_not_disturb_the_clients_own_ping) {
  Harness h(1);
  h.handshake();
  h.advance(20s);
  h.feed(h.server.ping(make_id(1)));
  h.flush();
  CHECK(h.session->next_deadline() == h.now + 30s);  // own ping still due at 50 s
  h.advance(30s);
  h.flush();
  CHECK(h.frames(peer::type_ping).size() == 2);  // the pong, then our ping
  const auto deadline = h.session->next_deadline();
  CHECK(deadline == h.now + 90s);

  // A ping from the server is not a pong: ours stays outstanding.
  h.advance(10s);
  h.feed(h.server.ping(make_id(2)));
  h.flush();
  CHECK(h.frames(peer::type_ping).size() == 3);
  CHECK(h.session->next_deadline() == deadline);
  h.advance(79s);
  CHECK(!h.end);
  h.feed(h.server.ping(make_id(3), "pong"));
  CHECK(h.session->next_deadline() == h.now + 50s);
}

TEST(frames_for_a_channel_we_just_closed_are_tolerated) {
  // A Close crosses with whatever the server sent before it saw ours.
  for (unsigned version = 0; version <= 2; ++version) {
    Harness h(version);
    h.handshake();
    const auto id = h.open(1);
    const auto other = h.open(2);
    h.session->abort(id);
    const auto crossing = [&] {
      Bytes input = h.server.data(make_id(1), peer::pattern(3000));
      peer::append(input, h.server.pause(make_id(1)));
      peer::append(input, h.server.resume(make_id(1)));
      peer::append(input, h.server.data(make_id(1), peer::pattern(70'000)));
      return input;
    };
    h.feed(crossing());  // our Close not yet written
    CHECK(h.begin_write());
    h.feed(crossing());  // our Close being written
    h.session->batch_written(h.now);
    h.feed(crossing());  // channel forgotten
    h.feed(h.server.close(make_id(1)));
    h.feed(h.server.close(make_id(1)));
    h.feed(h.server.data(make_id(2), peer::to_bytes("still fine")));
    CHECK(!h.end);
    CHECK(h.closed.size() == 1);
    CHECK(!h.received.contains(Harness::key(id)));
    CHECK(h.received[Harness::key(other)] == peer::to_bytes("still fine"));
    h.flush();
    CHECK(h.frames(peer::type_close).size() == 1);  // nothing sent in reply
    CHECK(h.frames(peer::type_data).empty());
  }
}

TEST(server_close_crossing_with_queued_output) {
  Harness h(1);
  h.handshake();
  const auto id = h.open(1);
  for (int i = 0; i < 8; ++i) h.session->write(id, peer::pattern(64 * 1024));
  REQUIRE(h.step());  // part of it written
  h.feed(h.server.close(make_id(1)));
  CHECK(h.closed[Harness::key(id)] == std::error_code{});
  h.server.frames.clear();
  h.flush();
  CHECK(h.server.frames.empty());  // the rest is dropped, no Close in reply
  CHECK(h.session->stats().channels_open == 0);
}

// --- data out ------------------------------------------------------------------

TEST(written_bytes_arrive_in_order_in_frames_of_at_most_64k) {
  Harness h(1);
  h.handshake();
  const auto id = h.open(1);
  const Bytes payload = peer::pattern(200'000);
  CHECK(h.session->write(id, std::span(payload).first(10)));
  CHECK(h.session->write(id, std::span(payload).subspan(10, 5000)));
  CHECK(h.session->write(id, std::span(payload).subspan(5010)));
  CHECK(h.session->write(id, {}));
  h.flush();
  CHECK(h.sent_data(1) == payload);
  for (const peer::Frame& frame : h.frames(peer::type_data)) {
    CHECK(!frame.payload.empty());
    CHECK(frame.payload.size() <= 64 * 1024);
  }
  CHECK(h.session->stats().bytes_sent == payload.size());
}

TEST(batch_holds_at_most_64_buffers_and_about_256k) {
  Harness h(1);
  h.handshake();
  std::vector<snitun::ChannelId> ids;
  for (unsigned n = 0; n < 100; ++n) ids.push_back(h.open(n));
  for (const auto id : ids) h.session->write(id, peer::pattern(10));
  CHECK(!h.take().empty());
  CHECK(h.last_buffers == 64);
  h.session->batch_written(h.now);

  Harness g(1);
  g.handshake();
  const auto id = g.open(1);
  const auto other = g.open(2);
  for (int i = 0; i < 8; ++i) g.session->write(id, peer::pattern(64 * 1024));
  g.session->write(other, peer::pattern(64 * 1024));
  const Bytes batch = g.take();
  CHECK(batch.size() == 4 * (64 * 1024 + 32));
}

TEST(channels_take_turns_and_a_paused_one_does_not_block_the_rest) {
  Harness h(1);
  h.handshake();
  const auto a = h.open(1);
  const auto b = h.open(2);
  const auto c = h.open(3);
  for (const auto id : {a, b, c}) {
    for (int i = 0; i < 3; ++i) h.session->write(id, peer::pattern(64 * 1024, id.index));
  }
  h.feed(h.server.pause(make_id(2)));
  h.flush();
  const auto frames = h.frames(peer::type_data);
  REQUIRE(frames.size() == 6);
  for (std::size_t i = 0; i < frames.size(); ++i) CHECK(frames[i].id == make_id(i % 2 == 0 ? 1 : 3));
  CHECK(!h.session->wants_write());

  h.feed(h.server.resume(make_id(2)));
  h.flush();
  CHECK(h.sent_data(2).size() == 3 * 64 * 1024);
  (void)b;
}

TEST(pause_stops_dequeuing_at_once) {
  Harness h(2);
  h.handshake();
  const auto id = h.open(1);
  for (int i = 0; i < 8; ++i) h.session->write(id, peer::pattern(64 * 1024));
  REQUIRE(h.step());  // first four frames
  h.feed(h.server.pause(make_id(1)));
  h.flush();
  CHECK(h.sent_data(1).size() == 4 * 64 * 1024);
  h.feed(h.server.resume(make_id(1)));
  h.flush();
  CHECK(h.sent_data(1).size() == 8 * 64 * 1024);
}

TEST(pause_and_resume_are_ignored_on_v0) {
  Harness h(0);
  h.handshake();
  const auto id = h.open(1);
  h.feed(h.server.pause(make_id(1)));
  h.session->write(id, peer::pattern(100));
  h.flush();
  CHECK(h.sent_data(1).size() == 100);
  CHECK(!h.end);
}

TEST(control_frames_go_ahead_of_data) {
  Harness h(1);
  h.handshake();
  const auto a = h.open(1);
  const auto b = h.open(2);
  h.session->write(a, peer::pattern(1000));
  h.session->want_data(b, false);
  h.feed(h.server.ping(make_id(9)));
  h.feed(h.server.open4(make_id(3), 0, 0, 0, 0));
  REQUIRE(h.step());
  REQUIRE(h.server.frames.size() == 4);
  CHECK(h.server.frames[0].type == peer::type_ping);
  CHECK(h.server.frames[1].type == peer::type_close);
  CHECK(h.server.frames[2].type == peer::type_pause);
  CHECK(h.server.frames[3].type == peer::type_data);
  CHECK(h.last_buffers == 3);  // all control headers share one buffer
}

// --- back-pressure -------------------------------------------------------------

TEST(producer_is_told_to_stop_and_to_go_on) {
  Harness h(1, small_budgets());
  h.handshake();
  const auto id = h.open(1);
  CHECK(h.session->write(id, peer::pattern(7999)));
  CHECK(h.log.size() == 1);
  CHECK(h.session->write(id, peer::pattern(1)));
  CHECK(h.log.back() == "writable 0 no");
  CHECK(h.session->write(id, peer::pattern(100)));  // still taken
  CHECK(h.log.size() == 2);
  h.flush();
  CHECK(h.log.back() == "writable 0 yes");
  CHECK(h.log.size() == 3);
  CHECK(h.sent_data(1).size() == 8100);
}

TEST(producer_that_ignores_the_signal_loses_the_channel) {
  Harness h(1, small_budgets());
  h.handshake();
  const auto id = h.open(1);
  h.feed(h.server.pause(make_id(1)));
  CHECK(h.session->write(id, peer::pattern(20000)));
  CHECK(!h.session->write(id, peer::pattern(1)));
  CHECK(!h.session->write(id, peer::pattern(1)));
  CHECK(h.closed.empty());  // reported once the Close is written
  h.flush();
  CHECK(h.frames(peer::type_data).empty());
  CHECK(h.frames(peer::type_close).size() == 1);
  CHECK(h.closed[Harness::key(id)] == errc::channel_output_limit);
}

TEST(connection_wide_output_budget_stops_every_producer) {
  Harness h(1, small_budgets());
  h.handshake();
  std::vector<snitun::ChannelId> ids;
  for (unsigned n = 0; n < 5; ++n) ids.push_back(h.open(n));
  h.log.clear();
  for (unsigned n = 0; n < 3; ++n) h.session->write(ids[n], peer::pattern(7000));
  CHECK(h.log.empty());
  h.session->write(ids[3], peer::pattern(7000));
  h.session->write(ids[3], peer::pattern(2000));  // 30000 queued in total
  CHECK(h.log.size() == 5);
  for (unsigned n = 0; n < 5; ++n) CHECK(h.has_log("writable " + std::to_string(n) + " no"));
  h.log.clear();
  h.flush();
  CHECK(h.log.size() == 5);
  for (unsigned n = 0; n < 5; ++n) CHECK(h.has_log("writable " + std::to_string(n) + " yes"));
}

TEST(consumer_stop_sends_pause_and_opposite_changes_cancel) {
  Harness h(1);
  h.handshake();
  const auto id = h.open(1);
  h.session->want_data(id, false);
  h.session->want_data(id, true);
  h.flush();
  CHECK(h.server.frames.empty());

  h.session->want_data(id, false);
  h.session->want_data(id, false);
  h.flush();
  CHECK(h.frames(peer::type_pause).size() == 1);
  h.session->want_data(id, true);
  h.session->want_data(id, false);
  h.flush();
  CHECK(h.server.frames.size() == 1);
  h.session->want_data(id, true);
  h.flush();
  CHECK(h.frames(peer::type_resume).size() == 1);
  CHECK(h.server.frames.size() == 2);

  Harness v0(0);
  v0.handshake();
  const auto id0 = v0.open(1);
  v0.session->want_data(id0, false);
  CHECK(!v0.session->wants_write());
}

TEST(what_is_in_flight_after_a_pause_fits_the_default_budget) {
  // A peer that honours Pause had already sent this much when the Pause
  // reached it. 4 MiB, the earlier default, closed such channels.
  static_assert(snitun::Budgets::default_input_limit == 64u * 1024 * 1024);
  Harness h(1);
  h.handshake();
  const auto id = h.open(1);
  h.session->want_data(id, false);
  h.flush();
  CHECK(h.frames(peer::type_pause).size() == 1);
  const Bytes burst = peer::pattern(4 * 1024 * 1024);
  for (int i = 0; i < 4; ++i) h.feed(h.server.data(make_id(1), burst));
  CHECK(h.closed.empty());
  CHECK(h.received[Harness::key(id)].size() == 16u * 1024 * 1024);

  h.session->want_data(id, true);  // the consumer caught up
  h.flush();
  CHECK(h.frames(peer::type_resume).size() == 1);
  h.feed(h.server.data(make_id(1), peer::pattern(100)));
  CHECK(h.received[Harness::key(id)].size() == 16u * 1024 * 1024 + 100);
  CHECK(h.closed.empty());
}

TEST(default_input_limit_follows_the_protocol_version) {
  const Bytes piece(4 * 1024 * 1024);
  struct Case {
    unsigned version;
    int pieces;  // of 4 MiB, up to the limit
  };
  for (const Case c : {Case{0, 64}, Case{1, 16}, Case{2, 16}}) {
    Harness h(c.version);
    h.keep_data = false;
    h.handshake();
    CHECK(h.session->version() == c.version);
    const auto id = h.open(1);
    h.session->want_data(id, false);
    for (int i = 0; i < c.pieces; ++i) h.feed(h.server.data(make_id(1), piece));
    h.flush();
    CHECK(h.closed.empty());
    h.feed(h.server.data(make_id(1), peer::pattern(1)));
    h.flush();
    CHECK(h.closed[Harness::key(id)] == errc::channel_input_limit);
  }
}

TEST(configured_input_limit_wins_on_version_0) {
  Harness h(0, small_budgets());
  h.handshake();
  const auto id = h.open(1);
  h.session->want_data(id, false);
  h.feed(h.server.data(make_id(1), peer::pattern(5000)));
  h.flush();
  CHECK(h.closed.empty());
  h.feed(h.server.data(make_id(1), peer::pattern(1)));
  h.flush();
  CHECK(h.closed[Harness::key(id)] == errc::channel_input_limit);
}

TEST(raising_only_the_channel_input_limit_raises_the_total_with_it) {
  // 128 MiB for one channel on version 1, where the default total is 64 MiB.
  const Bytes piece(4 * 1024 * 1024);
  snitun::SessionConfig config;
  config.budgets.channel_input_limit = 128u * 1024 * 1024;
  Harness h(1, config);
  h.keep_data = false;
  h.handshake();
  const auto id = h.open(1);
  h.session->want_data(id, false);
  for (int i = 0; i < 32; ++i) h.feed(h.server.data(make_id(1), piece));
  h.flush();
  CHECK(h.closed.empty());
  h.feed(h.server.data(make_id(1), peer::pattern(1)));
  h.flush();
  CHECK(h.closed[Harness::key(id)] == errc::channel_input_limit);
}

TEST(lowering_only_the_channel_input_limit_keeps_the_default_total) {
  // 8 MiB per channel on version 1: ten channels at 6 MiB each fit the default
  // total of 64 MiB, the eleventh crosses it.
  const Bytes piece(3 * 1024 * 1024);
  snitun::SessionConfig config;
  config.budgets.channel_input_limit = 8u * 1024 * 1024;
  Harness h(1, config);
  h.keep_data = false;
  h.handshake();
  for (unsigned n = 1; n <= 11; ++n) {
    const auto id = h.open(n);
    h.session->want_data(id, false);
    h.feed(h.server.data(make_id(n), piece));
    h.feed(h.server.data(make_id(n), piece));
    h.flush();
    if (n <= 10) CHECK(h.closed.empty());
  }
  REQUIRE(h.closed.size() == 1);
  CHECK(h.closed.begin()->second == errc::input_limit);
}

TEST(several_slow_consumers_below_their_own_limit_share_the_total) {
  // Version 0, four uploads into consumers that all said stop: 30 MiB each is
  // far below the limit of a channel and together below the total.
  Harness h(0);
  h.keep_data = false;
  h.handshake();
  std::vector<snitun::ChannelId> ids;
  for (unsigned n = 0; n < 9; ++n) {
    ids.push_back(h.open(n));
    h.session->want_data(ids.back(), false);
  }
  const Bytes piece(3 * 1024 * 1024);
  for (int round = 0; round < 10; ++round) {
    for (unsigned n = 0; n < 4; ++n) h.feed(h.server.data(make_id(n), piece));
  }
  h.flush();
  CHECK(h.closed.empty());
  CHECK(h.received_bytes == 120u * 1024 * 1024);

  // Nine such channels do not fit into 256 MiB: the ninth to cross the line
  // costs one of them its channel, not the tunnel and not the others.
  for (int round = 0; round < 10; ++round) {
    for (unsigned n = 4; n < 9; ++n) h.feed(h.server.data(make_id(n), piece));
  }
  h.flush();
  CHECK(!h.end);
  CHECK(h.closed.size() == 1);
  CHECK(h.closed.begin()->second == errc::input_limit);
  CHECK(h.session->stats().channels_open == 8);
}

TEST(peer_that_keeps_sending_costs_the_slow_consumer_its_channel_only) {
  // Version 1 with a peer that does not act on Pause, and version 0, which has
  // no Pause: the same bound.
  for (const unsigned version : {0U, 1U}) {
    Harness h(version, small_budgets());
    h.handshake();
    const auto id = h.open(1);
    const auto other = h.open(2);
    h.feed(h.server.data(make_id(1), peer::pattern(9000)));  // wanted: not counted
    h.session->want_data(id, false);
    h.flush();
    h.feed(h.server.data(make_id(1), peer::pattern(5000)));  // still delivered
    CHECK(h.received[Harness::key(id)].size() == 14000);
    h.feed(h.server.data(make_id(1), peer::pattern(1)));
    CHECK(h.received[Harness::key(id)].size() == 14000);
    h.feed(h.server.data(make_id(1), peer::pattern(10)));  // dropped while closing
    h.feed(h.server.data(make_id(2), peer::pattern(10)));
    CHECK(h.received[Harness::key(other)].size() == 10);
    h.flush();
    CHECK(h.frames(peer::type_pause).size() == (version == 0 ? 0U : 1U));
    CHECK(h.frames(peer::type_close).size() == 1);
    CHECK(h.closed.size() == 1);
    CHECK(h.closed[Harness::key(id)] == errc::channel_input_limit);
    CHECK(!h.end);
  }
}

TEST(resuming_the_consumer_resets_its_count) {
  Harness h(1, small_budgets());
  h.handshake();
  const auto id = h.open(1);
  for (int round = 0; round < 5; ++round) {
    h.session->want_data(id, false);
    h.feed(h.server.data(make_id(1), peer::pattern(4000)));
    h.session->want_data(id, true);
  }
  h.flush();
  CHECK(h.closed.empty());
  CHECK(h.received[Harness::key(id)].size() == 20000);
}

TEST(total_input_budget_closes_the_largest_holder_not_the_one_that_crosses_it) {
  Harness h(1, small_budgets());  // 5000 per channel, 12000 in total
  h.handshake();
  std::vector<snitun::ChannelId> ids;
  for (unsigned n = 0; n < 4; ++n) {
    ids.push_back(h.open(n));
    h.session->want_data(ids[n], false);
  }
  h.feed(h.server.data(make_id(0), peer::pattern(4500)));
  h.feed(h.server.data(make_id(1), peer::pattern(3000)));
  h.feed(h.server.data(make_id(2), peer::pattern(4000)));
  h.flush();
  CHECK(h.closed.empty());

  // Channel 3 crosses the line with its first bytes. It keeps its channel and
  // its data; channel 0 holds the most and goes.
  h.feed(h.server.data(make_id(3), peer::pattern(1000)));
  h.flush();
  CHECK(h.closed.size() == 1);
  CHECK(h.closed[Harness::key(ids[0])] == errc::input_limit);
  CHECK(h.received[Harness::key(ids[3])].size() == 1000);
  CHECK(h.frames(peer::type_close).size() == 1);

  // The closed channel gave its share back: 8000 are counted now.
  h.feed(h.server.data(make_id(3), peer::pattern(3900)));
  h.flush();
  CHECK(h.closed.size() == 1);
  // The next overflow again takes the largest, here the one that crossed.
  h.feed(h.server.data(make_id(3), peer::pattern(100)));
  h.feed(h.server.data(make_id(1), peer::pattern(100)));
  h.flush();
  CHECK(h.closed.size() == 2);
  CHECK(h.closed[Harness::key(ids[3])] == errc::input_limit);
  CHECK(h.received[Harness::key(ids[1])].size() == 3100);
  CHECK(!h.end);
}

TEST(fast_consumer_next_to_slow_ones_keeps_its_channel_and_its_data) {
  Harness h(1, small_budgets());
  h.handshake();
  const auto fast = h.open(9);
  std::vector<snitun::ChannelId> slow;
  for (unsigned n = 0; n < 3; ++n) {
    slow.push_back(h.open(n));
    h.session->want_data(slow[n], false);
  }
  for (int round = 0; round < 20; ++round) {
    for (unsigned n = 0; n < 3; ++n) h.feed(h.server.data(make_id(n), peer::pattern(1000)));
    h.feed(h.server.data(make_id(9), peer::pattern(5000)));
    h.flush();
  }
  CHECK(h.closed.size() == 3);  // every slow one, sooner or later
  CHECK(!h.closed.contains(Harness::key(fast)));
  CHECK(h.received[Harness::key(fast)].size() == 100'000);
  CHECK(h.session->stats().channels_open == 1);
  CHECK(!h.end);
}

// --- owned buffers -------------------------------------------------------------

TEST(owned_buffer_is_sent_from_the_callers_memory_and_released_when_written) {
  Harness h(1);
  h.handshake();
  const auto id = h.open(1);
  harness::Owned owned(peer::pattern(30'000));
  CHECK(h.session->write_owned(id, owned.buffer()));
  const auto batch = h.session->next_batch(h.now);
  REQUIRE(batch.size() == 2);
  CHECK(batch[1].data == owned.data.data());  // no copy
  CHECK(batch[1].size == 30'000);
  CHECK(owned.released == 0);
  for (const snitun::ConstBuffer& buffer : batch) {
    h.server.absorb({static_cast<const std::byte*>(buffer.data), buffer.size});
  }
  h.session->batch_written(h.now);
  CHECK(owned.released == 1);
  CHECK(h.sent_data(1) == owned.data);
  CHECK(h.session->stats().bytes_sent == 30'000);
}

TEST(owned_buffer_above_64k_goes_out_in_frames_and_keeps_its_place_in_the_order) {
  Harness h(1);
  h.handshake();
  const auto id = h.open(1);
  harness::Owned owned(peer::pattern(150'000, 2));
  const Bytes before = peer::pattern(700, 3);
  const Bytes after = peer::pattern(900, 4);
  h.session->write(id, before);
  h.session->write_owned(id, owned.buffer());
  h.session->write(id, after);
  REQUIRE(h.begin_write());  // one batch: 700, three pieces of the buffer, 900
  CHECK(owned.released == 0);
  h.session->batch_written(h.now);
  CHECK(owned.released == 1);
  CHECK(!h.session->wants_write());
  CHECK(h.frames(peer::type_data).size() == 5);
  Bytes expected = before;
  peer::append(expected, owned.data);
  peer::append(expected, after);
  CHECK(h.sent_data(1) == expected);
  for (const peer::Frame& frame : h.frames(peer::type_data)) CHECK(frame.payload.size() <= 65536);
  CHECK(owned.released == 1);
}

TEST(owned_buffer_in_flight_is_released_only_when_the_write_is_over) {
  Harness h(1);
  h.handshake();
  const auto id = h.open(1);
  harness::Owned flying(peer::pattern(300'000));
  harness::Owned waiting(peer::pattern(5000));
  h.session->write_owned(id, flying.buffer());
  h.session->write_owned(id, waiting.buffer());
  REQUIRE(h.begin_write());  // a batch ends at 256 KiB: part of `flying` is with the transport
  CHECK(h.frames(peer::type_data).size() == 4);
  h.session->abort(id);
  CHECK(flying.released == 0);  // the transport still reads it
  CHECK(waiting.released == 1);
  h.session->batch_written(h.now);
  CHECK(flying.released == 1);
  h.flush();
  CHECK(h.frames(peer::type_close).size() == 1);
  CHECK(flying.released == 1);
  CHECK(waiting.released == 1);
}

TEST(owned_buffer_that_is_not_taken_is_released_before_write_returns) {
  Harness h(1, small_budgets());  // 20000 per channel
  h.handshake();
  const auto id = h.open(1);
  harness::Owned empty(Bytes{});
  CHECK(h.session->write_owned(id, empty.buffer()));
  CHECK(empty.released == 1);

  harness::Owned too_large(peer::pattern(20'001));
  CHECK(!h.session->write_owned(id, too_large.buffer()));
  CHECK(too_large.released == 1);
  h.flush();
  CHECK(h.closed[Harness::key(id)] == errc::channel_output_limit);

  harness::Owned late(peer::pattern(10));
  CHECK(!h.session->write_owned(id, late.buffer()));  // the channel is gone
  CHECK(late.released == 1);
  CHECK(!h.session->write_owned(snitun::ChannelId{}, late.buffer()));  // never existed
  CHECK(late.released == 2);
}

TEST(owned_buffers_are_released_once_however_the_channel_or_the_session_ends) {
  {  // the peer closes the channel
    Harness h(1);
    h.handshake();
    const auto id = h.open(1);
    harness::Owned owned(peer::pattern(1000));
    h.session->write_owned(id, owned.buffer());
    h.feed(h.server.close(make_id(1)));
    CHECK(owned.released == 1);
  }
  {  // close() gives up after the drain time
    Harness h(1);
    h.handshake();
    const auto id = h.open(1);
    h.feed(h.server.pause(make_id(1)));
    harness::Owned owned(peer::pattern(1000));
    h.session->write_owned(id, owned.buffer());
    h.session->close(id, 5s, h.now);
    h.advance(5s);
    CHECK(owned.released == 1);
  }
  {  // stop() with one buffer in flight and one queued, then the write completes
    Harness h(1);
    h.handshake();
    const auto id = h.open(1);
    harness::Owned flying(peer::pattern(1000));
    harness::Owned queued(peer::pattern(1000));
    h.session->write_owned(id, flying.buffer());
    REQUIRE(h.begin_write());
    h.session->write_owned(id, queued.buffer());
    h.session->stop();
    CHECK(queued.released == 1);
    CHECK(flying.released == 0);
    h.session->batch_written(h.now);
    CHECK(flying.released == 1);
    h.session.reset();
    CHECK(flying.released == 1);
    CHECK(queued.released == 1);
  }
  {  // the session is destroyed with a write still running
    Harness h(1);
    h.handshake();
    const auto id = h.open(1);
    harness::Owned flying(peer::pattern(100'000));
    harness::Owned queued(peer::pattern(1000));
    h.session->write_owned(id, flying.buffer());
    h.session->write_owned(id, queued.buffer());
    REQUIRE(h.begin_write());
    h.session.reset();
    CHECK(flying.released == 1);
    CHECK(queued.released == 1);
  }
}

// --- close states --------------------------------------------------------------

TEST(close_flushes_then_sends_close) {
  Harness h(1);
  h.handshake();
  const auto id = h.open(1);
  h.session->write(id, peer::pattern(300'000));
  h.session->close(id, 10s, h.now);
  CHECK(!h.session->write(id, peer::pattern(1)));
  CHECK(h.session->stats().channels_open == 0);
  h.feed(h.server.data(make_id(1), peer::pattern(10)));  // no longer delivered
  CHECK(h.received.empty());
  h.flush();
  CHECK(h.sent_data(1) == peer::pattern(300'000));
  REQUIRE(!h.server.frames.empty());
  CHECK(h.server.frames.back().type == peer::type_close);
  CHECK(h.frames(peer::type_close).size() == 1);
  CHECK(h.log.back() == "close 0 0");
  CHECK(h.closed.size() == 1);
  CHECK(!h.session->remote_address(id));
}

TEST(close_of_an_idle_channel_sends_close_at_once) {
  Harness h(1);
  h.handshake();
  const auto id = h.open(1);
  h.session->close(id, 10s, h.now);
  CHECK(h.closed.empty());
  REQUIRE(h.step());
  CHECK(h.frames(peer::type_close).size() == 1);
  CHECK(h.closed[Harness::key(id)] == std::error_code{});
}

TEST(close_of_a_paused_channel_gives_up_after_the_drain_time) {
  Harness h(1);
  h.handshake();
  const auto id = h.open(1);
  const auto late = h.open(2);
  h.feed(h.server.pause(make_id(1)));
  h.feed(h.server.pause(make_id(2)));
  h.session->write(id, peer::pattern(5000));
  h.session->write(late, peer::pattern(5000));
  h.session->close(late, 20s, h.now);
  h.session->close(id, 10s, h.now);
  CHECK(h.session->next_deadline() == h.now + 10s);
  h.flush();
  CHECK(h.server.frames.empty());
  h.advance(9s);
  h.flush();
  CHECK(h.server.frames.empty());
  h.advance(1s);
  h.flush();
  CHECK(h.frames(peer::type_data).empty());
  CHECK(h.frames(peer::type_close).size() == 1);
  CHECK(h.closed[Harness::key(id)] == errc::drain_timeout);
  CHECK(h.session->next_deadline() == h.now + 10s);

  // The other one is resumed in time and completes.
  h.feed(h.server.resume(make_id(2)));
  h.flush();
  CHECK(h.sent_data(2).size() == 5000);
  CHECK(h.closed[Harness::key(late)] == std::error_code{});
  CHECK(h.session->next_deadline() == h.now + 40s);  // only the ping is left
}

TEST(abort_discards_and_sends_close) {
  Harness h(1);
  h.handshake();
  const auto id = h.open(1);
  h.session->write(id, peer::pattern(300'000));
  h.session->abort(id);
  h.session->abort(id);
  h.flush();
  CHECK(h.frames(peer::type_data).empty());
  CHECK(h.frames(peer::type_close).size() == 1);
  CHECK(h.closed[Harness::key(id)] == std::error_code{});

  // abort also cuts a flush short
  const auto second = h.open(2);
  h.server.frames.clear();
  h.session->write(second, peer::pattern(300'000));
  h.session->close(second, 10s, h.now);
  h.session->abort(second);
  h.flush();
  CHECK(h.frames(peer::type_data).empty());
  CHECK(h.frames(peer::type_close).size() == 1);
}

TEST(abort_with_a_block_in_flight_keeps_that_block_valid) {
  Harness h(1);
  h.handshake();
  const auto id = h.open(1);
  const Bytes payload = peer::pattern(1000);
  h.session->write(id, payload);
  const auto batch = h.session->next_batch(h.now);
  REQUIRE(batch.size() == 2);
  h.session->abort(id);
  h.feed(h.server.close(make_id(1)));  // the peer closes too: slot released
  CHECK(h.closed[Harness::key(id)] == std::error_code{});
  const auto reused = h.open(2);  // slot reused while the old block is in flight
  CHECK(reused.index == id.index);
  h.session->write(reused, peer::pattern(50));
  CHECK(std::memcmp(batch[1].data, payload.data(), payload.size()) == 0);  // sanitizers check the read
  for (const snitun::ConstBuffer& buffer : batch) {
    h.server.absorb({static_cast<const std::byte*>(buffer.data), buffer.size});
  }
  h.session->batch_written(h.now);
  h.flush();
  CHECK(h.sent_data(2).size() == 50);
  CHECK(h.session->stats().bytes_sent == 1050);
}

TEST(remote_close_discards_output_and_reports_once) {
  Harness h(1);
  h.handshake();
  const auto id = h.open(1);
  h.session->write(id, peer::pattern(5000));
  h.feed(h.server.close(make_id(1)));
  CHECK(h.log == (std::vector<std::string>{"channel 0", "close 0 0"}));
  CHECK(!h.session->write(id, peer::pattern(1)));
  h.session->close(id, 1s, h.now);
  h.session->abort(id);
  h.session->want_data(id, false);
  h.flush();
  CHECK(h.server.frames.empty());  // no Close back, no data
  h.feed(h.server.close(make_id(1)));
  CHECK(h.log.size() == 2);
}

TEST(remote_close_during_a_local_close) {
  {  // while flushing
    Harness h(1);
    h.handshake();
    const auto id = h.open(1);
    h.feed(h.server.pause(make_id(1)));
    h.session->write(id, peer::pattern(5000));
    h.session->close(id, 10s, h.now);
    h.feed(h.server.close(make_id(1)));
    CHECK(h.closed[Harness::key(id)] == std::error_code{});
    h.flush();
    CHECK(h.server.frames.empty());
    CHECK(h.session->next_deadline() == h.now + 50s);
  }
  {  // our Close queued but not handed out
    Harness h(1);
    h.handshake();
    const auto id = h.open(1);
    h.session->abort(id);
    h.feed(h.server.close(make_id(1)));
    CHECK(h.closed.size() == 1);
    h.flush();
    CHECK(h.server.frames.empty());
    const auto again = h.open(1);  // the ID is free again
    CHECK(again.generation != id.generation);
  }
  {  // our Close in flight
    Harness h(1);
    h.handshake();
    const auto id = h.open(1);
    h.session->abort(id);
    CHECK(h.begin_write());
    h.feed(h.server.close(make_id(1)));
    CHECK(h.closed.empty());
    h.session->batch_written(h.now);
    CHECK(h.closed.size() == 1);
  }
}

TEST(stale_handle_does_nothing_after_the_slot_is_reused) {
  Harness h(1);
  h.handshake();
  const auto old = h.open(1);
  h.feed(h.server.close(make_id(1)));
  const auto fresh = h.open(2);
  REQUIRE(fresh.index == old.index);
  CHECK(!h.session->write(old, peer::pattern(10)));
  h.session->abort(old);
  h.session->close(old, 1s, h.now);
  h.session->want_data(old, false);
  CHECK(!h.session->remote_address(old));
  h.flush();
  CHECK(h.server.frames.empty());
  CHECK(h.session->write(fresh, peer::pattern(10)));
  CHECK(!h.session->write({500, 1}, peer::pattern(10)));
}

// --- re-entry ------------------------------------------------------------------

TEST(close_and_abort_from_inside_on_data) {
  for (const bool use_abort : {false, true}) {
    Harness h(1);
    h.handshake();
    const auto id = h.open(1);
    h.data_hook = [&](snitun::ChannelId ch, std::span<const std::byte>) {
      h.session->write(ch, peer::pattern(100));
      if (use_abort) {
        h.session->abort(ch);
      } else {
        h.session->close(ch, 5s, h.now);
      }
    };
    Bytes input = h.server.data(make_id(1), peer::pattern(10));
    peer::append(input, h.server.data(make_id(1), peer::pattern(10)));
    peer::append(input, h.server.ping(make_id(8)));
    h.feed(input);
    CHECK(h.data_calls == 1);
    h.flush();
    CHECK(h.sent_data(1).size() == (use_abort ? 0u : 100u));
    CHECK(h.frames(peer::type_close).size() == 1);
    CHECK(h.frames(peer::type_ping).size() == 1);
    CHECK(h.closed[Harness::key(id)] == std::error_code{});
  }
}

TEST(write_and_close_from_inside_on_writable) {
  Harness h(1, small_budgets());
  h.handshake();
  const auto id = h.open(1);
  int calls = 0;
  h.writable_hook = [&](snitun::ChannelId ch, bool writable) {
    ++calls;
    if (writable) {
      // Resume followed by a pause within the same call.
      CHECK(h.session->write(ch, peer::pattern(9000)));
      if (calls > 4) h.session->close(ch, 5s, h.now);
    } else {
      CHECK(h.session->write(ch, peer::pattern(1)));
    }
  };
  h.session->write(id, peer::pattern(8000));
  CHECK(h.log == (std::vector<std::string>{"channel 0", "writable 0 no"}));
  h.flush();
  CHECK(calls == 5);
  CHECK(h.log == (std::vector<std::string>{"channel 0", "writable 0 no", "writable 0 yes", "writable 0 no",
                                           "writable 0 yes", "writable 0 no", "close 0 0"}));
  CHECK(h.sent_data(1).size() == 8000 + 2 * 9000 + 3);
}

TEST(calls_from_inside_on_close_and_on_channel) {
  Harness h(1);
  h.handshake();
  h.channel_hook = [&](snitun::ChannelId ch) {
    CHECK(h.session->write(ch, peer::to_bytes("early")));
    return true;
  };
  const auto a = h.open(1);
  const auto b = h.open(2);
  h.close_hook = [&](snitun::ChannelId ch, std::error_code) {
    CHECK(!h.session->write(ch, peer::pattern(1)));
    h.session->abort(ch);
    if (ch == a) h.session->abort(b);
  };
  h.feed(h.server.close(make_id(1)));
  h.flush();
  CHECK(h.closed.size() == 2);
  CHECK(h.sent_data(1).empty());
  CHECK(h.frames(peer::type_close).size() == 1);

  // Abort inside on_channel, accepted: on_close still comes, once.
  h.channel_hook = [&](snitun::ChannelId ch) {
    h.session->abort(ch);
    return true;
  };
  h.close_hook = nullptr;
  const auto c = h.open(3);
  h.flush();
  CHECK(h.closed.contains(Harness::key(c)));
  // Abort inside on_channel, then refused: no on_close.
  h.channel_hook = [&](snitun::ChannelId ch) {
    h.session->abort(ch);
    return false;
  };
  const auto d = h.open(4);
  h.flush();
  CHECK(!h.closed.contains(Harness::key(d)));
  CHECK(h.frames(peer::type_close).size() == 3);
}

TEST(producers_go_on_when_the_blocking_output_is_discarded) {
  // Three channels the server paused hold all the output; a fourth is told to
  // stop because of them. `how` is the way their output goes away.
  for (const int how : {0, 1, 2}) {
    snitun::SessionConfig config;
    config.budgets.output_high = 512 * 1024;
    config.budgets.output_low = 256 * 1024;
    Harness h(1, config);
    h.handshake();
    const std::array<snitun::ChannelId, 3> holders{h.open(1), h.open(2), h.open(3)};
    h.open(4);
    for (unsigned n = 1; n <= 3; ++n) h.feed(h.server.pause(make_id(n)));
    const Bytes chunk(200 * 1024);
    for (const auto id : holders) h.session->write(id, chunk);
    h.flush();
    REQUIRE(h.has_log("writable 3 no"));
    for (unsigned n = 0; n < 3; ++n) {
      if (n < 2) CHECK(!h.has_log("writable 3 yes"));  // 400 KiB are still above the low mark
      if (how == 0) h.feed(h.server.close(make_id(n + 1)));
      if (how == 1) h.session->abort(holders[n]);
      if (how == 2) h.session->close(holders[n], 1s, h.now);
    }
    if (how == 2) h.advance(1s);         // the drain time passes
    CHECK(h.has_log("writable 3 yes"));  // without waiting for a batch
  }
}

TEST(a_total_low_mark_of_zero_lets_producers_go_on_when_all_is_written) {
  snitun::SessionConfig config;
  config.budgets.output_high = 1;
  config.budgets.output_low = 0;
  REQUIRE(!snitun::Session::validate(config));
  Harness h(1, config);
  h.handshake();
  const auto id = h.open(1);
  CHECK(h.session->write(id, peer::pattern(100)));
  REQUIRE(h.has_log("writable 0 no"));
  h.flush();
  CHECK(h.has_log("writable 0 yes"));

  // The same mark for one channel, which always worked.
  snitun::SessionConfig per_channel;
  per_channel.budgets.channel_output_high = 1;
  per_channel.budgets.channel_output_low = 0;
  Harness c(1, per_channel);
  c.handshake();
  const auto other = c.open(1);
  CHECK(c.session->write(other, peer::pattern(100)));
  REQUIRE(c.has_log("writable 0 no"));
  c.flush();
  CHECK(c.has_log("writable 0 yes"));
}

TEST(alternating_small_copies_and_owned_pieces_count_the_memory_they_hold) {
  Harness h(1);
  h.handshake();
  const auto id = h.open(1);
  static const std::byte one{1};
  // Each pair holds a 4 KiB block for two bytes of payload.
  std::size_t pairs = 0;
  std::size_t stopped_at = 0;
  while (pairs < 100'000 && h.session->write(id, {&one, 1}) &&
         h.session->write_owned(id, {&one, 1, nullptr, nullptr})) {
    ++pairs;
    if (stopped_at == 0 && h.has_log("writable 0 no")) stopped_at = pairs;
  }
  CHECK(stopped_at != 0);
  CHECK(stopped_at <= 64);  // the high-water mark is 256 KiB
  CHECK(pairs <= 256);      // and the limit 1 MiB
  h.flush();
  CHECK(h.closed[Harness::key(id)] == errc::channel_output_limit);
}

TEST(overhead_of_owned_pieces_is_given_back_when_they_are_written) {
  // If the charge for overhead leaked, the channel would stop being writable.
  Harness h(1);
  h.handshake();
  const auto id = h.open(1);
  static const std::byte one{1};
  for (int round = 0; round < 2000; ++round) {
    for (int i = 0; i < 20; ++i) {
      REQUIRE(h.session->write(id, {&one, 1}));
      REQUIRE(h.session->write_owned(id, {&one, 1, nullptr, nullptr}));
    }
    h.flush();
  }
  CHECK(!h.has_log("writable 0 no"));
  CHECK(h.closed.empty());
  CHECK(h.session->stats().bytes_sent == 2000u * 40u);
  // The same when the pieces are discarded instead of written.
  for (int round = 0; round < 2000; ++round) {
    const auto other = h.open(100 + static_cast<unsigned>(round));
    for (int i = 0; i < 20; ++i) {
      REQUIRE(h.session->write(other, {&one, 1}));
      REQUIRE(h.session->write_owned(other, {&one, 1, nullptr, nullptr}));
    }
    if (round % 2 == 0) REQUIRE(h.begin_write());  // part of it is in flight when it is discarded
    h.session->abort(other);
    if (round % 2 == 0) h.session->batch_written(h.now);
    h.flush();
  }
  CHECK(!h.has_log("writable 0 no"));
  REQUIRE(h.session->write(id, peer::pattern(200'000)));
  CHECK(!h.has_log("writable 0 no"));  // output_high (32 MiB) would be long reached
}

TEST(very_long_drain_time_does_not_overflow) {
  Harness h(1);
  h.handshake();
  const auto id = h.open(1);
  h.feed(h.server.pause(make_id(1)));
  h.session->write(id, peer::pattern(10));
  h.session->close(id, std::chrono::milliseconds::max(), h.now);
  CHECK(h.session->next_deadline() == h.now + 50s);  // the ping; the drain time is a year away
  CHECK(snitun::detail::deadline_after(h.now, std::chrono::milliseconds::max()) ==
        h.now + std::chrono::hours(24 * 365));
  CHECK(snitun::detail::deadline_after(h.now, std::chrono::milliseconds::min()) == h.now);
  CHECK(snitun::detail::deadline_after(h.now, 5s) == h.now + 5s);
}

TEST(unusable_configuration_is_refused_by_start) {
  const auto refused = [](const auto& change) {
    snitun::SessionConfig config;
    change(config);
    Harness h(1, config);
    const std::error_code ec = h.session->start(h.now + 30s);
    CHECK(snitun::Session::validate(config) == ec);
    CHECK(h.session->wants_write() == !ec);
    return ec == std::errc::invalid_argument;
  };
  CHECK(!refused([](snitun::SessionConfig&) {}));
  CHECK(refused([](snitun::SessionConfig& c) { c.max_channels = 0; }));
  CHECK(refused([](snitun::SessionConfig& c) { c.max_channels = static_cast<std::size_t>(-1); }));
  CHECK(!refused([](snitun::SessionConfig& c) { c.max_channels = 1; }));
  CHECK(refused([](snitun::SessionConfig& c) { c.budgets.channel_output_low = c.budgets.channel_output_high; }));
  CHECK(refused([](snitun::SessionConfig& c) { c.budgets.channel_output_high = 0; }));
  CHECK(refused([](snitun::SessionConfig& c) { c.budgets.channel_output_limit = c.budgets.channel_output_high - 1; }));
  CHECK(refused([](snitun::SessionConfig& c) { c.budgets.output_low = c.budgets.output_high; }));
  CHECK(!refused([](snitun::SessionConfig& c) { c.budgets.channel_output_limit = c.budgets.channel_output_high; }));
}

TEST(on_writable_waits_until_the_channel_is_accepted) {
  Harness h(1, small_budgets());
  h.handshake();
  std::size_t lines_inside = 0;
  h.channel_hook = [&](snitun::ChannelId ch) {
    CHECK(h.session->write(ch, peer::pattern(8000)));  // reaches the high-water mark
    lines_inside = h.log.size();
    return true;
  };
  const auto first = h.open(1);
  CHECK(lines_inside == 1);  // only "channel 0"
  CHECK(h.log.back() == "writable 0 no");
  CHECK(h.log.size() == 2);
  h.flush();

  // The same when writes to other channels stop every producer.
  h.channel_hook = nullptr;
  const auto second = h.open(2);
  bool told_inside = true;
  h.channel_hook = [&](snitun::ChannelId) {
    h.session->write(first, peer::pattern(15000));  // output_high is 30000
    h.session->write(second, peer::pattern(15000));
    told_inside = h.has_log("writable 2 no");
    return true;
  };
  h.open(3);
  CHECK(!told_inside);
  CHECK(h.log.back() == "writable 2 no");
}

TEST(refused_channel_never_gets_on_writable) {
  Harness h(1, small_budgets());
  h.handshake();
  h.channel_hook = [&](snitun::ChannelId ch) {
    CHECK(h.session->write(ch, peer::pattern(8000)));
    return false;
  };
  h.feed(h.server.open4(make_id(1)));
  h.flush();
  CHECK(!h.has_log("writable 0 no"));
  CHECK(h.sent_data(1).empty());
  CHECK(h.frames(peer::type_close).size() == 1);
}

// The callbacks are noexcept, so the session never has to survive one that
// throws: the program ends where the exception left the callback.
static_assert(noexcept(std::declval<snitun::SessionEvents&>().on_established()));
static_assert(noexcept(std::declval<snitun::SessionEvents&>().on_channel({}, std::declval<const snitun::Address&>())));
static_assert(noexcept(std::declval<snitun::SessionEvents&>().on_data({}, {})));
static_assert(noexcept(std::declval<snitun::SessionEvents&>().on_writable({}, true)));
static_assert(noexcept(std::declval<snitun::SessionEvents&>().on_close({}, {})));
static_assert(noexcept(std::declval<snitun::SessionEvents&>().on_end({})));

TEST(exception_from_a_callback_terminates) {
  CHECK(check::terminates([] {
    Harness h(1);
    h.handshake();
    h.open(1);
    h.data_hook = [](snitun::ChannelId, std::span<const std::byte>) { throw std::runtime_error("user"); };
    h.feed(h.server.data(make_id(1), peer::pattern(10)));
  }));
  CHECK(check::terminates([] {
    Harness h(1);
    h.handshake();
    const auto a = h.open(1);
    h.session->abort(a);
    h.close_hook = [](snitun::ChannelId, std::error_code) { throw std::runtime_error("user"); };
    h.flush();
  }));
}

TEST(stop_from_inside_every_callback) {
  const auto expect_stopped = [](Harness& h, std::size_t channels) {
    CHECK(ended_with(h, errc::stopped));
    CHECK(h.closed.size() == channels);
    CHECK(h.log.back() == "end 10");
    CHECK(!h.session->wants_write());
    CHECK(h.take().empty());
    const std::size_t lines = h.log.size();
    h.feed(h.server.ping(make_id(1)));
    h.session->on_time(h.now + 1000s);
    h.session->stop();
    h.session->transport_closed();
    CHECK(h.log.size() == lines);
  };
  {  // on_established
    Harness h(1);
    h.established_hook = [&] { h.session->stop(); };
    REQUIRE(!h.session->start(h.now + 30s));
    h.take();
    h.session->batch_written(h.now);
    h.feed(h.server.challenge());
    h.take();
    h.session->batch_written(h.now);
    expect_stopped(h, 0);
  }
  {  // on_channel: the channel under construction is reported if accepted
    Harness h(1);
    h.handshake();
    h.channel_hook = [&](snitun::ChannelId) {
      h.session->stop();
      return true;
    };
    Bytes input = h.server.open4(make_id(1));
    peer::append(input, h.server.open4(make_id(2)));
    h.feed(input);
    CHECK(h.channels.size() == 1);
    expect_stopped(h, 1);
  }
  {  // on_data
    Harness h(1);
    h.handshake();
    h.open(1);
    h.open(2);
    h.data_hook = [&](snitun::ChannelId, std::span<const std::byte>) { h.session->stop(); };
    Bytes input = h.server.data(make_id(1), peer::pattern(10));
    peer::append(input, h.server.data(make_id(2), peer::pattern(10)));
    h.feed(input);
    CHECK(h.data_calls == 1);
    expect_stopped(h, 2);
  }
  {  // on_writable(false), inside write()
    Harness h(1, small_budgets());
    h.handshake();
    const auto id = h.open(1);
    h.writable_hook = [&](snitun::ChannelId, bool) { h.session->stop(); };
    h.session->write(id, peer::pattern(8000));
    expect_stopped(h, 1);
  }
  {  // on_writable(true), inside batch_written()
    Harness h(1, small_budgets());
    h.handshake();
    const auto id = h.open(1);
    h.session->write(id, peer::pattern(8000));
    h.writable_hook = [&](snitun::ChannelId, bool) { h.session->stop(); };
    h.flush();
    expect_stopped(h, 1);
  }
  {  // on_close after a remote Close
    Harness h(1);
    h.handshake();
    h.open(1);
    h.open(2);
    h.close_hook = [&](snitun::ChannelId, std::error_code) { h.session->stop(); };
    h.feed(h.server.close(make_id(1)));
    expect_stopped(h, 2);
  }
  {  // on_close after our Close was written: the others still get theirs
    Harness h(1);
    h.handshake();
    const auto a = h.open(1);
    const auto b = h.open(2);
    h.open(3);
    h.session->abort(a);
    h.session->abort(b);
    h.close_hook = [&](snitun::ChannelId, std::error_code) { h.session->stop(); };
    h.flush();
    expect_stopped(h, 3);
  }
  {  // on_end
    Harness h(1);
    h.handshake();
    h.open(1);
    h.end_hook = [&] { h.session->stop(); };
    h.session->stop();
    expect_stopped(h, 1);
  }
}

TEST(stop_reports_channels_then_the_end) {
  Harness h(1);
  h.handshake();
  const auto a = h.open(1);
  const auto b = h.open(2);
  h.session->write(a, peer::pattern(100));
  h.session->abort(b);
  h.session->stop();
  CHECK(h.log == (std::vector<std::string>{"channel 0", "channel 1", "close 0 10", "close 1 10", "end 10"}));
  CHECK(h.session->ended());
  CHECK(!h.session->write(a, peer::pattern(1)));
  CHECK(h.session->stats().channels_open == 0);
}

TEST(a_channel_closed_for_its_own_reason_keeps_that_reason_when_the_session_ends) {
  Harness h(1, small_budgets());
  h.handshake();
  const auto id = h.open(1);
  h.session->want_data(id, false);
  h.feed(h.server.data(make_id(1), peer::pattern(5001)));
  h.session->transport_closed();
  CHECK(h.closed[Harness::key(id)] == errc::channel_input_limit);
  CHECK(ended_with(h, errc::connection_lost));
}

// A crypto provider whose calls fail on request.
struct FailingCrypto {
  static inline bool fail_cipher_new = false;
  static inline bool fail_update = false;
  static inline bool fail_random = false;
  static inline bool fail_sha = false;

  static snitun::Crypto make() {
    fail_cipher_new = fail_update = fail_random = fail_sha = false;
    snitun::Crypto crypto;
    crypto.cipher_new = [](void*, bool encrypt, const std::byte* key, const std::byte* iv) noexcept -> void* {
      return fail_cipher_new ? nullptr : snitun::evp_crypto().cipher_new(nullptr, encrypt, key, iv);
    };
    crypto.cipher_update = [](void*, void* cipher, std::byte* data, std::size_t size) noexcept {
      return !fail_update && snitun::evp_crypto().cipher_update(nullptr, cipher, data, size);
    };
    crypto.cipher_free = [](void*, void* cipher) noexcept { snitun::evp_crypto().cipher_free(nullptr, cipher); };
    crypto.sha256 = [](void*, const std::byte* data, std::size_t size, std::byte* out) noexcept {
      return !fail_sha && snitun::evp_crypto().sha256(nullptr, data, size, out);
    };
    crypto.random_bytes = [](void*, std::byte* out, std::size_t size) noexcept {
      return !fail_random && snitun::evp_crypto().random_bytes(nullptr, out, size);
    };
    return crypto;
  }
};

TEST(a_failing_crypto_provider_ends_the_session_with_crypto_failed) {
  const snitun::Crypto crypto = FailingCrypto::make();
  {  // no cipher: start() reports it and nothing else happens
    Harness h(1);
    FailingCrypto::fail_cipher_new = true;
    snitun::Session session({}, harness::credentials(1), crypto, h);
    CHECK(session.start(h.now + 30s) == errc::crypto_failed);
    CHECK(!session.wants_write());
    CHECK(!h.end);
  }
  FailingCrypto::make();
  {  // the digest for the answer
    Harness h(1);
    h.session = std::make_unique<snitun::Session>(snitun::SessionConfig{}, harness::credentials(1), crypto, h);
    REQUIRE(!h.session->start(h.now + 30s));
    h.take();
    h.session->batch_written(h.now);
    FailingCrypto::fail_sha = true;
    h.feed(h.server.challenge());
    CHECK(ended_with(h, errc::crypto_failed));
  }
  FailingCrypto::make();
  for (const int step : {0, 1, 2}) {  // established: decrypting, random bytes, encrypting
    Harness h(1);
    h.session = std::make_unique<snitun::Session>(snitun::SessionConfig{}, harness::credentials(1), crypto, h);
    h.handshake();
    const auto id = h.open(1);
    harness::Owned owned(peer::pattern(1000));
    h.session->write_owned(id, owned.buffer());
    if (step == 0) {
      FailingCrypto::fail_update = true;
      h.feed(h.server.ping(make_id(3)));
    } else {
      // Each header takes 11 random bytes from a pool of 256: enough frames to
      // need the provider again.
      if (step == 1) FailingCrypto::fail_random = true;
      if (step == 2) FailingCrypto::fail_update = true;
      for (int i = 0; i < 40 && !h.end; ++i) {
        h.session->write(id, peer::pattern(10));
        if (h.session->next_batch(h.now).empty()) break;
        h.session->batch_written(h.now);
      }
    }
    CHECK(ended_with(h, errc::crypto_failed));
    CHECK(h.closed[Harness::key(id)] == errc::crypto_failed);
    h.session.reset();
    CHECK(owned.released == 1);
    FailingCrypto::make();
  }
}

TEST(secret_is_move_only_and_cleared) {
  snitun::Secret a(peer::pattern(32));
  const std::byte* where = a.bytes().data();
  snitun::Secret b(std::move(a));
  CHECK(a.empty());
  CHECK(b.size() == 32);
  CHECK(b.bytes().data() == where);
  a = std::move(b);
  CHECK(b.empty());
  a.clear();
  CHECK(a.empty() && a.bytes().data() == nullptr);
  CHECK(!std::is_copy_constructible_v<snitun::Secret>);
  CHECK(!std::is_copy_constructible_v<snitun::Credentials>);
}

TEST(the_version_header_and_the_build_agree) {
  CHECK(std::string(SNITUN_CLIENT_VERSION_STRING) == SNITUN_CLIENT_TEST_VERSION);
  static_assert(SNITUN_CLIENT_VERSION_MAJOR == SNITUN_CLIENT_TEST_VERSION_MAJOR);
  static_assert(SNITUN_CLIENT_VERSION_MINOR == SNITUN_CLIENT_TEST_VERSION_MINOR);
  static_assert(SNITUN_CLIENT_VERSION_PATCH == SNITUN_CLIENT_TEST_VERSION_PATCH);
  static_assert(SNITUN_CLIENT_VERSION_TWEAK == SNITUN_CLIENT_TEST_VERSION_TWEAK);
  std::string date = std::to_string(SNITUN_CLIENT_VERSION_MAJOR) + "." + std::to_string(SNITUN_CLIENT_VERSION_MINOR) +
                     "." + std::to_string(SNITUN_CLIENT_VERSION_PATCH);
  if constexpr (SNITUN_CLIENT_VERSION_TWEAK != 0) date += "." + std::to_string(SNITUN_CLIENT_VERSION_TWEAK);
  CHECK(SNITUN_CLIENT_VERSION_STRING == date);
}

TEST(error_codes_have_a_category_and_text) {
  const std::error_code ec = errc::ping_timeout;
  CHECK(std::string(ec.category().name()) == "snitun");
  CHECK(!ec.message().empty());
  CHECK(ec == errc::ping_timeout);
  CHECK(ec != errc::connect_timeout);
  // Every value has its own text, and none falls through to the default.
  std::set<std::string> texts;
  for (int value = 1; value <= 15; ++value) texts.insert(snitun::make_error_code(static_cast<errc>(value)).message());
  CHECK(texts.size() == 15);
  CHECK(!texts.contains(snitun::make_error_code(static_cast<errc>(16)).message()));
}

// The numbers are part of the API once released: a value keeps its number.
static_assert(static_cast<int>(errc::resolve_failed) == 1);
static_assert(static_cast<int>(errc::connect_failed) == 2);
static_assert(static_cast<int>(errc::connect_timeout) == 3);
static_assert(static_cast<int>(errc::token_invalid) == 4);
static_assert(static_cast<int>(errc::unsupported_version) == 5);
static_assert(static_cast<int>(errc::handshake_closed) == 6);
static_assert(static_cast<int>(errc::connection_lost) == 7);
static_assert(static_cast<int>(errc::ping_timeout) == 8);
static_assert(static_cast<int>(errc::protocol_error) == 9);
static_assert(static_cast<int>(errc::stopped) == 10);
static_assert(static_cast<int>(errc::crypto_failed) == 11);
static_assert(static_cast<int>(errc::channel_input_limit) == 12);
static_assert(static_cast<int>(errc::input_limit) == 13);
static_assert(static_cast<int>(errc::channel_output_limit) == 14);
static_assert(static_cast<int>(errc::drain_timeout) == 15);

CHECK_MAIN()
