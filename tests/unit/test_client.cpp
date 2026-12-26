// SPDX-License-Identifier: MPL-2.0
// Client against a scripted server on a loopback socket, in one io_context.
#include <chrono>
#include <optional>
#include <stdexcept>

#include <asio/as_tuple.hpp>
#include <asio/awaitable.hpp>
#include <asio/co_spawn.hpp>
#include <asio/detached.hpp>
#include <asio/io_context.hpp>
#include <asio/ip/tcp.hpp>
#include <asio/post.hpp>
#include <asio/use_awaitable.hpp>
#include <asio/write.hpp>

#include "client/write_batch.hpp"
#include "harness.hpp"
#include "snitun/client.hpp"

using asio::ip::tcp;
using peer::Bytes;
using peer::make_id;
using snitun::errc;
using namespace std::chrono_literals;

namespace {

// Runs the loop until `done()` holds. False after five seconds.
template <typename Done>
bool run_until(asio::io_context& io, Done done) {
  const auto deadline = std::chrono::steady_clock::now() + 5s;
  while (!done()) {
    if (std::chrono::steady_clock::now() > deadline) return false;
    io.restart();
    io.run_one_for(20ms);
  }
  return true;
}

struct Connection {
  explicit Connection(tcp::socket s) : socket(std::move(s)) {}
  tcp::socket socket;
  Bytes input;
  std::array<std::byte, 65536> chunk{};
  bool closed = false;
};

struct Server {
  Server(asio::io_context& context, unsigned version)
      : io(context), acceptor(context, tcp::endpoint(asio::ip::address_v4::loopback(), 0)), version_(version) {
    accept();
  }

  std::uint16_t port() const { return acceptor.local_endpoint().port(); }

  void accept() {
    acceptor.async_accept([this](std::error_code ec, tcp::socket socket) {
      if (ec) return;
      connections.push_back(std::make_shared<Connection>(std::move(socket)));
      codec = std::make_unique<peer::Server>(harness::test_key(), harness::test_iv(), version_);
      read(connections.back());
      accept();
    });
  }

  void read(const std::shared_ptr<Connection>& connection) {
    connection->socket.async_read_some(
        asio::buffer(connection->chunk), [this, connection](std::error_code ec, std::size_t size) {
          if (ec) {
            connection->closed = true;
            return;
          }
          connection->input.insert(connection->input.end(), connection->chunk.begin(),
                                   connection->chunk.begin() + static_cast<std::ptrdiff_t>(size));
          read(connection);
        });
  }

  Connection& last() { return *connections.back(); }
  void send(const Bytes& bytes) { asio::write(last().socket, asio::buffer(bytes)); }

  /// Plays the server's part of the handshake on the newest connection.
  void handshake(std::size_t expected_connections = 1) {
    REQUIRE(run_until(io, [&] { return connections.size() == expected_connections; }));
    const Bytes token = harness::test_token();
    REQUIRE(run_until(io, [&] { return last().input.size() >= token.size(); }));
    CHECK(last().input == token);
    last().input.clear();
    send(codec->challenge());
    REQUIRE(run_until(io, [&] { return last().input.size() >= 32; }));
    CHECK(codec->answer_matches(last().input));
    last().input.clear();
  }

  /// Decodes what arrived and returns the payload sent on channel `n`.
  Bytes data_for(unsigned n) {
    codec->absorb(last().input);
    last().input.clear();
    Bytes out;
    for (const peer::Frame& frame : codec->frames) {
      if (frame.type == peer::type_data && frame.id == make_id(n)) peer::append(out, frame.payload);
    }
    return out;
  }

  std::size_t count(std::uint8_t type) {
    data_for(0);
    std::size_t total = 0;
    for (const peer::Frame& frame : codec->frames) total += frame.type == type ? 1 : 0;
    return total;
  }

  asio::io_context& io;
  tcp::acceptor acceptor;
  std::vector<std::shared_ptr<Connection>> connections;
  std::unique_ptr<peer::Server> codec;
  unsigned version_;
};

struct Events {
  std::optional<std::error_code> connected;
  std::optional<std::error_code> disconnected;
};

struct Echo final : snitun::ChannelHandler {
  explicit Echo(snitun::Channel ch) : channel(std::move(ch)) {}
  void on_data(std::span<const std::byte> data) noexcept override {
    received.insert(received.end(), data.begin(), data.end());
    if (data_hook) data_hook();
    if (echo) channel.write(data);
  }
  void on_writable(bool) noexcept override {}
  void on_close(std::error_code ec) noexcept override {
    CHECK(!closed);
    closed = ec;
    if (close_hook) close_hook();
  }
  snitun::Channel channel;
  bool echo = true;
  Bytes received;
  std::optional<std::error_code> closed;
  std::function<void()> data_hook;
  std::function<void()> close_hook;
};

/// Records what a channel is told; does nothing else.
struct Recorder final : snitun::ChannelHandler {
  void on_data(std::span<const std::byte>) noexcept override {}
  void on_writable(bool writable) noexcept override { writable_calls.push_back(writable); }
  void on_close(std::error_code) noexcept override {}
  std::vector<bool> writable_calls;
};

snitun::Options options_for(const Server& server) {
  snitun::Options options;
  options.host = "127.0.0.1";
  options.port = server.port();
  options.connect_timeout = 5s;
  return options;
}

struct Fixture {
  explicit Fixture(unsigned version = 1, void (*tune)(snitun::Options&) = nullptr)
      : server(io, version), client(std::make_unique<snitun::Client>(io.get_executor(), tuned(server, tune))) {
    client->set_on_channel([this](snitun::Channel channel) -> std::shared_ptr<snitun::ChannelHandler> {
      if (refuse) return nullptr;
      handlers.push_back(std::make_shared<Echo>(std::move(channel)));
      if (accept_hook) accept_hook();
      return handlers.back();
    });
    client->set_on_disconnect([this](std::error_code ec) {
      CHECK(!events.disconnected);
      events.disconnected = ec;
      if (disconnect_hook) disconnect_hook();
    });
  }

  static snitun::Options tuned(const Server& server, void (*tune)(snitun::Options&)) {
    snitun::Options options = options_for(server);
    if (tune != nullptr) tune(options);
    return options;
  }

  void connect() {
    events = {};
    client->connect(harness::credentials(server.version_), [this](std::error_code ec) {
      CHECK(!events.connected);
      events.connected = ec;
      if (connect_hook) connect_hook();
    });
  }

  void establish(std::size_t expected_connections = 1) {
    connect();
    CHECK(!events.connected);  // never from inside connect()
    server.handshake(expected_connections);
    REQUIRE(run_until(io, [&] { return events.connected.has_value(); }));
    REQUIRE(!*events.connected);
    CHECK(client->connected());
  }

  Echo& open(unsigned n) {
    const std::size_t before = handlers.size();
    server.send(server.codec->open4(make_id(n), 198, 51, 100, 7));
    REQUIRE(run_until(io, [&] { return handlers.size() == before + 1; }));
    return *handlers.back();
  }

  asio::io_context io;
  Server server;
  std::unique_ptr<snitun::Client> client;
  Events events;
  std::vector<std::shared_ptr<Echo>> handlers;
  bool refuse = false;
  std::function<void()> accept_hook;
  std::function<void()> connect_hook;
  std::function<void()> disconnect_hook;
};

}  // namespace

TEST(connects_and_carries_a_channel) {
  for (unsigned version = 0; version <= 2; ++version) {
    Fixture f(version);
    f.establish();
    Echo& echo = f.open(1);
    CHECK(echo.channel.remote_address() == asio::ip::make_address("198.51.100.7"));

    const Bytes payload = peer::pattern(50'000);
    f.server.send(f.server.codec->data(make_id(1), payload));
    Bytes back;
    REQUIRE(run_until(f.io, [&] {
      peer::append(back, f.server.data_for(1));
      f.server.codec->frames.clear();
      return back.size() >= payload.size();
    }));
    CHECK(back == payload);
    CHECK(echo.received == payload);
    CHECK(f.client->stats().bytes_received == payload.size());
    CHECK(f.client->stats().channels_open == 1);

    f.server.send(f.server.codec->close(make_id(1)));
    REQUIRE(run_until(f.io, [&] { return echo.closed.has_value(); }));
    CHECK(!*echo.closed);
    CHECK(!echo.channel.write(payload));
    CHECK(echo.channel.remote_address().is_unspecified());

    f.client->stop();
    REQUIRE(f.events.disconnected.has_value());
    CHECK(*f.events.disconnected == errc::stopped);
    CHECK(!f.client->connected());
    CHECK(f.client->stats().bytes_received == payload.size());  // kept after the end
    REQUIRE(run_until(f.io, [&] { return f.server.last().closed; }));
  }
}

TEST(ipv6_caller_address_on_v2) {
  Fixture f(2);
  f.establish();
  snitun::Address address;
  address.family = snitun::Address::Family::v6;
  address.bytes = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42};
  f.server.send(f.server.codec->open(make_id(1), address));
  REQUIRE(run_until(f.io, [&] { return f.handlers.size() == 1; }));
  CHECK(f.handlers[0]->channel.remote_address() == asio::ip::make_address("2001:db8::42"));
}

TEST(refused_channel_gets_close) {
  Fixture f;
  f.establish();
  f.refuse = true;
  f.server.send(f.server.codec->open4(make_id(1)));
  REQUIRE(run_until(f.io, [&] { return f.server.count(peer::type_close) == 1; }));
  CHECK(f.handlers.empty());
  CHECK(f.client->stats().channels_declined == 1);

  // Without a callback every channel is refused.
  f.client->set_on_channel(nullptr);
  f.server.send(f.server.codec->open4(make_id(2)));
  REQUIRE(run_until(f.io, [&] { return f.server.count(peer::type_close) == 2; }));
}

TEST(access_list_applies_to_new_channels) {
  Fixture f;
  snitun::Network net;
  net.address.bytes = {198, 51, 100, 0};
  net.prefix_length = 24;
  f.client->set_access_list(snitun::AccessList{snitun::AccessList::Action::block, {net}});
  f.establish();
  f.server.send(f.server.codec->open4(make_id(1), 198, 51, 100, 7));
  REQUIRE(run_until(f.io, [&] { return f.server.count(peer::type_close) == 1; }));
  CHECK(f.handlers.empty());
  f.client->set_access_list(std::nullopt);
  f.open(2);
}

TEST(close_flushes_and_abort_discards) {
  Fixture f;
  f.establish();
  Echo& first = f.open(1);
  const Bytes payload = peer::pattern(200'000);
  CHECK(first.channel.write(payload));
  first.channel.close();
  CHECK(!first.channel.write(payload));
  REQUIRE(run_until(f.io, [&] { return first.closed.has_value(); }));
  CHECK(!*first.closed);
  REQUIRE(run_until(f.io, [&] { return f.server.count(peer::type_close) == 1; }));
  CHECK(f.server.data_for(1) == payload);

  Echo& second = f.open(2);
  second.channel.want_data(false);
  second.channel.want_data(true);
  second.channel.abort();
  REQUIRE(run_until(f.io, [&] { return second.closed.has_value(); }));
  // The client reports the close when its write completed; the server may not
  // have read it yet.
  REQUIRE(run_until(f.io, [&] { return f.server.count(peer::type_close) == 2; }));
  // Outside a callback a call is written at once, so the Pause went out. The
  // Resume was still waiting when the channel was aborted: Close replaces it.
  CHECK(f.server.count(peer::type_pause) == 1);
  CHECK(f.server.count(peer::type_resume) == 0);
}

TEST(server_closing_during_the_handshake_fails_the_connect) {
  Fixture f;
  f.connect();
  REQUIRE(run_until(f.io, [&] { return f.server.connections.size() == 1 && !f.server.last().input.empty(); }));
  f.server.last().socket.close();
  REQUIRE(run_until(f.io, [&] { return f.events.connected.has_value(); }));
  CHECK(*f.events.connected == errc::handshake_closed);
  CHECK(!f.events.disconnected);
  CHECK(!f.client->connected());
}

TEST(connect_times_out_when_the_server_stays_silent) {
  asio::io_context io;
  Server server(io, 1);
  snitun::Options options = options_for(server);
  options.connect_timeout = 150ms;
  snitun::Client client(io.get_executor(), options);
  std::optional<std::error_code> result;
  const auto started = std::chrono::steady_clock::now();
  client.connect(harness::credentials(1), [&](std::error_code ec) { result = ec; });
  REQUIRE(run_until(io, [&] { return result.has_value(); }));
  CHECK(*result == errc::connect_timeout);
  CHECK(std::chrono::steady_clock::now() - started >= 150ms);
  REQUIRE(run_until(io, [&] { return !server.connections.empty() && server.last().closed; }));
}

TEST(connect_times_out_when_the_challenge_stays_incomplete) {
  Fixture f(1, [](snitun::Options& options) { options.connect_timeout = 200ms; });
  f.connect();
  REQUIRE(run_until(f.io, [&] { return !f.server.connections.empty() && !f.server.last().input.empty(); }));
  Bytes challenge = f.server.codec->challenge();
  challenge.resize(16);
  f.server.send(challenge);
  REQUIRE(run_until(f.io, [&] { return f.events.connected.has_value(); }));
  CHECK(*f.events.connected == errc::connect_timeout);
  CHECK(!f.client->connected());
  CHECK(!f.events.disconnected);
}

TEST(connect_failures_before_the_handshake) {
  asio::io_context io;
  std::uint16_t dead_port;
  {
    tcp::acceptor probe(io, tcp::endpoint(asio::ip::address_v4::loopback(), 0));
    dead_port = probe.local_endpoint().port();
  }
  snitun::Options options;
  options.host = "127.0.0.1";
  options.port = dead_port;
  options.connect_timeout = 5s;
  {
    snitun::Client client(io.get_executor(), options);
    std::optional<std::error_code> result;
    client.connect(harness::credentials(1), [&](std::error_code ec) { result = ec; });
    REQUIRE(run_until(io, [&] { return result.has_value(); }));
    CHECK(*result == errc::connect_failed);
  }
  {
    // A reserved top-level domain (RFC 6761): the lookup fails without a long
    // wait on every platform, also where a single-label name is tried by
    // other means first.
    options.host = "snitun-client-test.invalid";
    snitun::Client client(io.get_executor(), options);
    std::optional<std::error_code> result;
    client.connect(harness::credentials(1), [&](std::error_code ec) { result = ec; });
    REQUIRE(run_until(io, [&] { return result.has_value(); }));
    CHECK(*result == errc::resolve_failed);
  }
  {  // bad credentials: reported from the executor, and nothing is connected
    snitun::Client client(io.get_executor(), options);
    std::optional<std::error_code> result;
    client.connect(harness::credentials(7), [&](std::error_code ec) { result = ec; });
    CHECK(!result);
    REQUIRE(run_until(io, [&] { return result.has_value(); }));
    CHECK(*result == errc::unsupported_version);
  }
}

TEST(second_connect_is_refused_while_one_is_active) {
  Fixture f;
  f.connect();
  std::optional<std::error_code> second;
  f.client->connect(harness::credentials(1), [&](std::error_code ec) { second = ec; });
  REQUIRE(run_until(f.io, [&] { return second.has_value(); }));
  CHECK(*second == std::errc::operation_in_progress);
  f.server.handshake();
  REQUIRE(run_until(f.io, [&] { return f.events.connected.has_value(); }));
  second.reset();
  f.client->connect(harness::credentials(1), [&](std::error_code ec) { second = ec; });
  REQUIRE(run_until(f.io, [&] { return second.has_value(); }));
  CHECK(*second == std::errc::already_connected);
  CHECK(f.client->connected());
}

TEST(stop_while_connecting_fails_the_connect_with_stopped) {
  Fixture f;
  f.connect();
  f.client->stop();
  REQUIRE(f.events.connected.has_value());
  CHECK(*f.events.connected == errc::stopped);
  f.client->stop();  // nothing left to stop

  // Later, during the handshake.
  f.connect();
  REQUIRE(run_until(f.io, [&] { return !f.server.connections.empty() && !f.server.last().input.empty(); }));
  f.client->stop();
  CHECK(*f.events.connected == errc::stopped);
  CHECK(!f.events.disconnected);
}

TEST(stop_in_every_other_state) {
  Fixture f;
  f.client->stop();  // never connected: nothing happens
  CHECK(!f.events.connected);

  f.establish();
  Echo& echo = f.open(1);
  std::vector<std::string> order;
  echo.close_hook = [&] { order.push_back("close"); };
  f.disconnect_hook = [&] { order.push_back("disconnect"); };
  f.client->stop();  // established, from outside a callback
  CHECK((order == std::vector<std::string>{"close", "disconnect"}));
  CHECK(*echo.closed == errc::stopped);
  CHECK(*f.events.disconnected == errc::stopped);
  CHECK(!f.client->connected());
  CHECK(!echo.channel.write(peer::pattern(1)));

  f.client->stop();  // already stopped
  CHECK(order.size() == 2);
  REQUIRE(run_until(f.io, [&] { return f.server.last().closed; }));

  f.establish(2);  // and the client is usable again
  f.open(2);
}

TEST(refused_connect_is_not_reported_after_the_client_is_gone) {
  Fixture f;
  f.connect();
  bool second_reported = false;
  f.client->connect(harness::credentials(1), [&](std::error_code) { second_reported = true; });
  f.client.reset();
  f.io.restart();
  f.io.run_for(50ms);
  CHECK(!second_reported);
  CHECK(!f.events.connected);
}

TEST(v0_tunnel_carries_data_and_sends_no_pause) {
  Fixture f(0);
  f.establish();
  Echo& echo = f.open(1);
  echo.channel.want_data(false);
  echo.channel.want_data(true);
  const Bytes payload = peer::pattern(70'000);
  f.server.send(f.server.codec->data(make_id(1), payload));
  REQUIRE(run_until(f.io, [&] { return f.server.data_for(1).size() == payload.size(); }));
  CHECK(f.server.data_for(1) == payload);
  CHECK(f.server.count(peer::type_pause) == 0);
  CHECK(f.server.count(peer::type_resume) == 0);
}

TEST(slow_consumer_loses_its_channel_when_the_server_keeps_sending) {
  // A server that does not act on Pause. The slow channel is closed at its
  // budget; the tunnel and the other channel go on.
  Fixture f(1, [](snitun::Options& options) { options.session.budgets.channel_input_limit = 100'000; });
  f.establish();
  Echo& slow = f.open(1);
  Echo& fast = f.open(2);
  slow.echo = false;
  slow.channel.want_data(false);
  REQUIRE(run_until(f.io, [&] { return f.server.count(peer::type_pause) == 1; }));
  const Bytes chunk = peer::pattern(60'000);
  f.server.send(f.server.codec->data(make_id(1), chunk));
  f.server.send(f.server.codec->data(make_id(2), chunk));
  REQUIRE(run_until(f.io, [&] { return slow.received.size() == 60'000; }));
  CHECK(!slow.closed);
  f.server.send(f.server.codec->data(make_id(1), chunk));
  REQUIRE(run_until(f.io, [&] { return slow.closed.has_value(); }));
  CHECK(*slow.closed == errc::channel_input_limit);
  f.server.send(f.server.codec->data(make_id(2), chunk));
  REQUIRE(run_until(f.io, [&] { return f.server.data_for(2).size() == 120'000; }));
  CHECK(!fast.closed);
  CHECK(f.client->connected());
  CHECK(f.server.count(peer::type_close) == 1);
}

TEST(owned_buffer_through_a_channel) {
  Fixture f;
  f.establish();
  Echo& echo = f.open(1);
  harness::Owned owned(peer::pattern(100'000));
  CHECK(echo.channel.write_owned(owned.buffer()));
  REQUIRE(run_until(f.io, [&] { return owned.released == 1; }));
  REQUIRE(run_until(f.io, [&] { return f.server.data_for(1).size() == owned.data.size(); }));
  CHECK(f.server.data_for(1) == owned.data);

  echo.channel.abort();
  CHECK(!echo.channel.write_owned(owned.buffer()));  // not taken: released at once
  CHECK(owned.released == 2);
  snitun::Channel empty;
  CHECK(!empty.write_owned(owned.buffer()));
  CHECK(owned.released == 3);
}

TEST(lost_connection_ends_channels_then_reports_disconnect) {
  Fixture f;
  f.establish();
  Echo& echo = f.open(1);
  std::vector<std::string> order;
  echo.close_hook = [&] { order.push_back("close"); };
  f.disconnect_hook = [&] { order.push_back("disconnect"); };
  f.server.last().socket.close();
  REQUIRE(run_until(f.io, [&] { return f.events.disconnected.has_value(); }));
  CHECK(*f.events.disconnected == errc::connection_lost);
  REQUIRE(echo.closed.has_value());
  CHECK(*echo.closed == errc::connection_lost);
  CHECK(order == (std::vector<std::string>{"close", "disconnect"}));
}

TEST(protocol_violation_disconnects) {
  Fixture f;
  f.establish();
  f.server.send(f.server.codec->raw(make_id(1), 0x77, 0, {}, {}));
  REQUIRE(run_until(f.io, [&] { return f.events.disconnected.has_value(); }));
  CHECK(*f.events.disconnected == errc::protocol_error);
  REQUIRE(run_until(f.io, [&] { return f.server.last().closed; }));
}

TEST(reconnect_reuses_the_client_and_old_handles_stay_dead) {
  Fixture f;
  f.establish();
  Echo& old = f.open(1);
  snitun::Channel old_channel = old.channel;
  f.disconnect_hook = [&] {
    // Reconnect from inside on_disconnect.
    f.disconnect_hook = nullptr;
    f.client->connect(harness::credentials(1), [&](std::error_code ec) { f.events.connected = ec; });
  };
  f.events.connected.reset();
  f.server.last().socket.close();
  REQUIRE(run_until(f.io, [&] { return f.events.disconnected.has_value(); }));
  f.server.handshake(2);
  REQUIRE(run_until(f.io, [&] { return f.events.connected.has_value(); }));
  CHECK(!*f.events.connected);

  Echo& fresh = f.open(1);  // same slot, same wire ID, new connection
  CHECK(!old_channel.write(peer::to_bytes("stale")));
  old_channel.abort();
  old_channel.close();
  old_channel.want_data(false);
  CHECK(old_channel.remote_address().is_unspecified());
  CHECK(fresh.channel.write(peer::to_bytes("fresh")));
  REQUIRE(run_until(f.io, [&] { return f.server.data_for(1) == peer::to_bytes("fresh"); }));
  CHECK(f.server.count(peer::type_close) == 0);
  CHECK(!fresh.closed);
}

TEST(stop_from_inside_callbacks) {
  {  // inside the connect callback
    Fixture f;
    f.connect_hook = [&] { f.client->stop(); };
    f.connect();
    f.server.handshake();
    REQUIRE(run_until(f.io, [&] { return f.events.disconnected.has_value(); }));
    CHECK(*f.events.disconnected == errc::stopped);
  }
  {  // inside accept
    Fixture f;
    f.establish();
    f.accept_hook = [&] { f.client->stop(); };
    f.server.send(f.server.codec->open4(make_id(1)));
    REQUIRE(run_until(f.io, [&] { return f.events.disconnected.has_value(); }));
    REQUIRE(f.handlers.size() == 1);
    CHECK(f.handlers[0]->closed == std::error_code(errc::stopped));
  }
  {  // inside on_data
    Fixture f;
    f.establish();
    Echo& echo = f.open(1);
    echo.data_hook = [&] { f.client->stop(); };
    f.server.send(f.server.codec->data(make_id(1), peer::pattern(100)));
    REQUIRE(run_until(f.io, [&] { return f.events.disconnected.has_value(); }));
    CHECK(echo.closed == std::error_code(errc::stopped));
    CHECK(!echo.channel.write(peer::pattern(1)));
  }
  {  // inside on_close
    Fixture f;
    f.establish();
    Echo& echo = f.open(1);
    Echo& other = f.open(2);
    echo.close_hook = [&] { f.client->stop(); };
    f.server.send(f.server.codec->close(make_id(1)));
    REQUIRE(run_until(f.io, [&] { return f.events.disconnected.has_value(); }));
    CHECK(other.closed == std::error_code(errc::stopped));
  }
}

TEST(destroying_the_client_inside_callbacks) {
  {  // inside the connect callback
    Fixture f;
    f.connect_hook = [&] { f.client.reset(); };
    f.connect();
    f.server.handshake();
    REQUIRE(run_until(f.io, [&] { return f.server.last().closed; }));
    CHECK(!f.events.disconnected);  // no callback after destruction
  }
  {  // inside accept
    Fixture f;
    f.establish();
    f.accept_hook = [&] { f.client.reset(); };
    f.server.send(f.server.codec->open4(make_id(1)));
    REQUIRE(run_until(f.io, [&] { return f.server.last().closed; }));
    CHECK(!f.handlers[0]->closed);
    CHECK(!f.handlers[0]->channel.write(peer::pattern(1)));
  }
  {  // inside on_data, with another channel open and more input in the same read
    Fixture f;
    f.establish();
    Echo& echo = f.open(1);
    Echo& other = f.open(2);
    echo.data_hook = [&] { f.client.reset(); };
    Bytes input = f.server.codec->data(make_id(1), peer::pattern(100));
    peer::append(input, f.server.codec->data(make_id(2), peer::pattern(100)));
    f.server.send(input);
    REQUIRE(run_until(f.io, [&] { return f.server.last().closed; }));
    CHECK(other.received.empty());
    CHECK(!other.closed);
    CHECK(!echo.closed);
  }
  {  // inside on_close
    Fixture f;
    f.establish();
    Echo& echo = f.open(1);
    echo.close_hook = [&] { f.client.reset(); };
    f.server.send(f.server.codec->close(make_id(1)));
    REQUIRE(run_until(f.io, [&] { return f.server.last().closed; }));
  }
  {  // inside on_disconnect
    Fixture f;
    f.establish();
    f.open(1);
    f.disconnect_hook = [&] { f.client.reset(); };
    f.server.last().socket.close();
    REQUIRE(run_until(f.io, [&] { return f.events.disconnected.has_value(); }));
    f.io.restart();
    f.io.run_for(20ms);
  }
  {  // while connecting, from outside
    Fixture f;
    f.connect();
    f.client.reset();
    f.io.restart();
    f.io.run_for(50ms);
    CHECK(!f.events.connected);
  }
}

TEST(a_handle_outlives_the_client) {
  snitun::Channel kept;
  {
    Fixture f;
    f.establish();
    kept = f.open(1).channel;
    CHECK(kept.write(peer::pattern(10)));
  }
  CHECK(!kept.write(peer::pattern(10)));
  kept.close();
  kept.abort();
  CHECK(kept.remote_address().is_unspecified());
  snitun::Channel empty;
  CHECK(!empty.write(peer::pattern(1)));
  empty.close();
}

TEST(writes_from_one_callback_leave_in_one_piece) {
  // Three writes inside one on_data: one Data frame, not three, because output
  // is written when the callback has returned.
  Fixture f;
  f.establish();
  Echo& echo = f.open(1);
  echo.data_hook = [&] {
    echo.channel.write(peer::to_bytes("a"));
    echo.channel.write(peer::to_bytes("b"));
  };
  f.server.send(f.server.codec->data(make_id(1), peer::to_bytes("c")));
  REQUIRE(run_until(f.io, [&] { return f.server.data_for(1).size() == 3; }));
  CHECK(f.server.data_for(1) == peer::to_bytes("abc"));
  CHECK(f.server.count(peer::type_data) == 1);
}

// The wrapper of docs/client.md, word for word.
template <typename Token>
auto async_connect(snitun::Client& client, snitun::Credentials credentials, Token&& token) {
  return asio::async_initiate<Token, void(std::error_code)>(
      [&client](auto handler, snitun::Credentials given) {
        // connect() takes a std::function, which must be copyable; a completion
        // handler may be move-only.
        auto shared = std::make_shared<decltype(handler)>(std::move(handler));
        client.connect(std::move(given), [shared](std::error_code ec) { std::move (*shared)(ec); });
      },
      token, std::move(credentials));
}

TEST(connect_can_be_awaited_with_the_documented_wrapper) {
  Fixture f;
  std::optional<std::error_code> up;
  std::optional<std::error_code> refused;
  asio::co_spawn(
      f.io,
      [&]() -> asio::awaitable<void> {
        up = std::get<0>(
            co_await async_connect(*f.client, harness::credentials(1), asio::as_tuple(asio::use_awaitable)));
        try {
          co_await async_connect(*f.client, harness::credentials(1), asio::use_awaitable);
        } catch (const std::system_error& error) {
          refused = error.code();
        }
      },
      asio::detached);
  f.server.handshake();
  REQUIRE(run_until(f.io, [&] { return refused.has_value(); }));
  CHECK(!*up);
  CHECK(*refused == std::errc::already_connected);
  CHECK(f.client->connected());
}

TEST(server_ping_gets_a_pong) {
  Fixture f;
  f.establish();
  f.server.send(f.server.codec->ping(make_id(31)));
  REQUIRE(run_until(f.io, [&] { return f.server.count(peer::type_ping) == 1; }));
  CHECK(f.server.codec->frames[0].id == make_id(31));
}

TEST(write_inside_the_accept_callback) {
  Fixture f;
  f.establish();
  auto recorder = std::make_shared<Recorder>();
  f.client->set_on_channel([&](snitun::Channel channel) -> std::shared_ptr<snitun::ChannelHandler> {
    CHECK(channel.write(Bytes(300 * 1024)));  // above the high-water mark
    CHECK(recorder->writable_calls.empty());
    return recorder;
  });
  f.server.send(f.server.codec->open4(make_id(1), 198, 51, 100, 7));
  REQUIRE(run_until(f.io, [&] { return !recorder->writable_calls.empty(); }));
  CHECK(recorder->writable_calls.front() == false);
  REQUIRE(run_until(f.io, [&] { return f.server.data_for(1).size() == 300 * 1024; }));
}

TEST(burst_of_blocked_callers_keeps_the_tunnel) {
  Fixture f;
  f.establish();
  Echo& live = f.open(1);
  snitun::AccessList list;
  list.action = snitun::AccessList::Action::block;
  snitun::Network network;
  network.address.bytes = {10, 0, 0, 0};
  network.prefix_length = 8;
  list.networks.push_back(network);
  f.client->set_access_list(list);
  Bytes burst;
  for (unsigned i = 0; i < 1100; ++i) peer::append(burst, f.server.codec->open4(make_id(1000 + i), 10, 0, 0, 1));
  f.server.send(burst);
  f.server.send(f.server.codec->data(make_id(1), peer::pattern(100)));
  REQUIRE(run_until(f.io, [&] { return f.server.data_for(1).size() == 100; }));  // the echo
  CHECK(!f.events.disconnected);
  CHECK(!live.closed);
  CHECK(f.server.count(peer::type_close) + f.client->stats().refusals_dropped == 1100);
}

static_assert(noexcept(std::declval<snitun::ChannelHandler&>().on_data({})));
static_assert(noexcept(std::declval<snitun::ChannelHandler&>().on_writable(true)));
static_assert(noexcept(std::declval<snitun::ChannelHandler&>().on_close({})));

TEST(exception_from_a_callback_terminates) {
  // A channel handler.
  CHECK(check::terminates([] {
    Fixture f;
    f.establish();
    Echo& echo = f.open(1);
    echo.data_hook = [] { throw std::runtime_error("user"); };
    f.server.send(f.server.codec->data(make_id(1), Bytes(100)));
    run_until(f.io, [&] { return false; });
  }));
  // The std::function callbacks: connect, on_channel, on_disconnect.
  CHECK(check::terminates([] {
    Fixture f;
    f.connect_hook = [] { throw std::runtime_error("user"); };
    f.establish();
  }));
  CHECK(check::terminates([] {
    Fixture f;
    f.establish();
    f.connect_hook = [] { throw std::runtime_error("user"); };
    f.connect();  // refused, because a connection exists
    run_until(f.io, [&] { return false; });
  }));
  CHECK(check::terminates([] {
    Fixture f;
    f.establish();
    f.accept_hook = [] { throw std::runtime_error("user"); };
    f.server.send(f.server.codec->open4(make_id(1), 198, 51, 100, 7));
    run_until(f.io, [&] { return false; });
  }));
  CHECK(check::terminates([] {
    Fixture f;
    f.establish();
    f.disconnect_hook = [] { throw std::runtime_error("user"); };
    f.client->stop();
  }));
}

TEST(very_long_timeouts_do_not_overflow) {
  Fixture f(1, [](snitun::Options& options) {
    options.connect_timeout = std::chrono::milliseconds::max();
    options.drain_timeout = std::chrono::milliseconds::max();
  });
  f.establish();
  Echo& echo = f.open(1);
  echo.channel.write(Bytes(10));
  echo.channel.close();
  REQUIRE(run_until(f.io, [&] { return echo.closed.has_value(); }));
  CHECK(!*echo.closed);
}

TEST(unusable_options_are_refused_by_connect) {
  Fixture f(1,
            [](snitun::Options& options) { options.session.budgets.output_low = options.session.budgets.output_high; });
  f.connect();
  REQUIRE(run_until(f.io, [&] { return f.events.connected.has_value(); }));
  CHECK(*f.events.connected == std::errc::invalid_argument);
  CHECK(f.server.connections.empty());
  CHECK(!f.client->connected());
}

// --- writing a batch -----------------------------------------------------------

namespace {

// Takes at most `limit` bytes per call and records what each call was offered.
struct FakeStream {
  struct Offer {
    std::size_t buffers = 0;
    std::size_t bytes = 0;
  };

  FakeStream(asio::io_context& context, std::size_t most, std::size_t failing = 0)
      : io(context), limit(most), fail_at(failing) {}

  template <typename Buffers, typename Handler>
  void async_write_some(const Buffers& buffers, Handler handler) {
    Offer offer;
    std::size_t taken = 0;
    for (const asio::const_buffer& buffer : buffers) {
      ++offer.buffers;
      offer.bytes += buffer.size();
      const std::size_t part = std::min(buffer.size(), limit - taken);
      const auto* p = static_cast<const std::byte*>(buffer.data());
      written.insert(written.end(), p, p + part);
      taken += part;
    }
    offers.push_back(offer);
    const std::error_code ec =
        offers.size() == fail_at ? std::make_error_code(std::errc::broken_pipe) : std::error_code{};
    asio::post(io, [handler = std::move(handler), ec, taken]() mutable { handler(ec, ec ? 0 : taken); });
  }

  asio::io_context& io;
  std::size_t limit;
  std::size_t fail_at;  // the call that fails, counted from 1; 0 for none
  Bytes written;
  std::vector<Offer> offers;
};

}  // namespace

TEST(batch_is_offered_to_the_socket_whole) {
  // A batch as the session makes them: 64 buffers, more than 64 KiB.
  std::vector<Bytes> pieces;
  Bytes all;
  for (unsigned i = 0; i < 64; ++i) {
    pieces.push_back(peer::pattern(i % 2 == 0 ? 32 : 5000, static_cast<std::uint8_t>(i)));
    peer::append(all, pieces.back());
  }
  for (const std::size_t limit : {std::size_t{1} << 30, std::size_t{100'000}, std::size_t{4999}, std::size_t{1}}) {
    std::vector<asio::const_buffer> buffers;
    for (const Bytes& piece : pieces) buffers.emplace_back(piece.data(), piece.size());
    asio::io_context io;
    FakeStream stream(io, limit);
    int calls = 0;
    std::error_code result;
    snitun::detail::write_batch(stream, buffers.data(), buffers.data() + buffers.size(), [&](std::error_code ec) {
      ++calls;
      result = ec;
    });
    io.run();
    CHECK(calls == 1);
    CHECK(!result);
    CHECK(stream.written == all);
    // One call takes what the socket takes: nothing holds part of the batch back.
    CHECK(stream.offers[0].buffers == 64);
    CHECK(stream.offers[0].bytes == all.size());
    CHECK(stream.offers.size() == (all.size() + limit - 1) / limit);
  }
}

TEST(batch_write_reports_an_error_once) {
  const Bytes piece = peer::pattern(1000);
  std::vector<asio::const_buffer> buffers(4, asio::const_buffer(piece.data(), piece.size()));
  asio::io_context io;
  FakeStream stream(io, 1500, 2);
  int calls = 0;
  std::error_code result;
  snitun::detail::write_batch(stream, buffers.data(), buffers.data() + buffers.size(), [&](std::error_code ec) {
    ++calls;
    result = ec;
  });
  io.run();
  CHECK(calls == 1);
  CHECK(result == std::errc::broken_pipe);
  CHECK(stream.offers.size() == 2);
}

CHECK_MAIN()
