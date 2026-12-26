// SPDX-License-Identifier: MPL-2.0
// Test tool: connects to a SniTun server and forwards every channel to one TCP
// address. The interoperability tests use it; it is not installed.
//
//   snitun_forward <credentials-file> <server-host> <server-port> <target-host> <target-port>
//
// The credentials file holds one `name=value` per line: token, aes_key (hex),
// aes_iv (hex), protocol_version, and optionally channel_input_limit (bytes,
// for tests that need a small budget). It prints
// "connected" when the handshake is done, "channel <caller address>" for every
// channel and "disconnected: <reason>" when the tunnel ends.
//
// "connected" does not mean that the server accepted the client: a server that
// turns it away after the handshake (a wrong key, for example) shows as
// "connected" and, right after, "disconnected". The tool makes one attempt and
// exits; a service that reconnects has to back off after such a disconnect as
// after a failed attempt. See docs/client.md.
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <map>
#include <string>
#include <vector>

#include <asio/io_context.hpp>
#include <asio/ip/tcp.hpp>
#include <asio/signal_set.hpp>
#include <asio/write.hpp>

#include "snitun/client.hpp"

namespace {

using asio::ip::tcp;

constexpr std::size_t pending_high = 256 * 1024;
constexpr std::size_t pending_low = 64 * 1024;

class Forward final : public snitun::ChannelHandler, public std::enable_shared_from_this<Forward> {
 public:
  Forward(asio::io_context& io, snitun::Channel channel) : channel_(std::move(channel)), socket_(io) {}

  void start(const tcp::endpoint& target) {
    socket_.async_connect(target, [self = shared_from_this()](std::error_code ec) {
      if (self->channel_gone_) return;
      if (ec) return self->channel_.abort();
      std::error_code ignored;
      self->socket_.set_option(tcp::no_delay(true), ignored);
      self->connected_ = true;
      self->write_target();
      self->read_target();
    });
  }

  void on_data(std::span<const std::byte> data) noexcept override {
    pending_.insert(pending_.end(), data.begin(), data.end());
    if (!input_stopped_ && pending_.size() > pending_high) {
      input_stopped_ = true;
      channel_.want_data(false);
    }
    write_target();
  }

  void on_writable(bool writable) noexcept override {
    writable_ = writable;
    if (writable && std::exchange(read_waiting_, false)) read_target();
  }

  void on_close(std::error_code reason) noexcept override {
    channel_gone_ = true;
    if (reason) {
      // The channel failed, for example because this queue grew beyond the
      // client's input limit. The limit bounds memory only if the queue goes
      // now, so the target is closed without waiting for it to read.
      std::vector<std::byte>().swap(pending_);
      return close_target();
    }
    // An orderly Close ends both directions; what the channel delivered still
    // goes out.
    if (!connected_ || (!writing_ && pending_.empty())) close_target();
  }

 private:
  void close_target() {
    std::error_code ignored;
    socket_.close(ignored);
  }

  void write_target() {
    if (!connected_ || writing_ || pending_.empty()) return;
    writing_ = true;
    in_flight_.swap(pending_);
    asio::async_write(socket_, asio::buffer(in_flight_), [self = shared_from_this()](std::error_code ec, std::size_t) {
      self->writing_ = false;
      self->in_flight_.clear();
      if (ec) {
        self->pending_.clear();
        if (!self->channel_gone_) self->channel_.abort();
        return self->close_target();
      }
      if (self->input_stopped_ && self->pending_.size() < pending_low) {
        self->input_stopped_ = false;
        self->channel_.want_data(true);
      }
      if (self->pending_.empty() && self->channel_gone_) return self->close_target();
      self->write_target();
    });
  }

  void read_target() {
    socket_.async_read_some(asio::buffer(buffer_), [self = shared_from_this()](std::error_code ec, std::size_t size) {
      if (self->channel_gone_) return;
      if (ec) return self->channel_.close();  // sends what is queued, then Close
      if (!self->channel_.write({self->buffer_.data(), size})) return;
      if (self->writable_) {
        self->read_target();
      } else {
        self->read_waiting_ = true;
      }
    });
  }

  snitun::Channel channel_;
  tcp::socket socket_;
  std::vector<std::byte> pending_;
  std::vector<std::byte> in_flight_;
  std::array<std::byte, 64 * 1024> buffer_{};
  bool connected_ = false;
  bool writing_ = false;
  bool writable_ = true;
  bool read_waiting_ = false;
  bool input_stopped_ = false;
  bool channel_gone_ = false;
};

bool from_hex(const std::string& hex, std::vector<std::byte>& out) {
  if (hex.size() % 2 != 0) return false;
  out.clear();
  for (std::size_t i = 0; i < hex.size(); i += 2) {
    char* end = nullptr;
    const std::string pair = hex.substr(i, 2);
    const long value = std::strtol(pair.c_str(), &end, 16);
    if (end != pair.c_str() + 2) return false;
    out.push_back(static_cast<std::byte>(value));
  }
  return true;
}

bool read_credentials(const char* path, snitun::Credentials& credentials, snitun::Budgets& budgets) {
  std::ifstream file(path);
  if (!file) return false;
  std::map<std::string, std::string> values;
  for (std::string line; std::getline(file, line);) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    const std::size_t split = line.find('=');
    if (split != std::string::npos) values[line.substr(0, split)] = line.substr(split + 1);
  }
  std::vector<std::byte> key;
  std::vector<std::byte> iv;
  if (!from_hex(values["aes_key"], key) || !from_hex(values["aes_iv"], iv)) return false;
  const std::string& token = values["token"];
  credentials.token = snitun::Secret(std::as_bytes(std::span(token.data(), token.size())));
  credentials.aes_key = snitun::Secret(key);
  credentials.aes_iv = snitun::Secret(iv);
  credentials.protocol_version = static_cast<unsigned>(std::atoi(values["protocol_version"].c_str()));
  if (values.contains("channel_input_limit")) {
    budgets.channel_input_limit = static_cast<std::size_t>(std::atoll(values["channel_input_limit"].c_str()));
  }
  return true;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc != 6) {
    std::fprintf(stderr, "usage: %s <credentials-file> <server-host> <server-port> <target-host> <target-port>\n",
                 argv[0]);
    return 2;
  }
  snitun::Credentials credentials;
  snitun::Options options;
  if (!read_credentials(argv[1], credentials, options.session.budgets)) {
    std::fprintf(stderr, "cannot read credentials from %s\n", argv[1]);
    return 2;
  }

  asio::io_context io;
  std::error_code ec;
  const asio::ip::address target_address = asio::ip::make_address(argv[4], ec);
  if (ec) {
    std::fprintf(stderr, "target host must be an IP address\n");
    return 2;
  }
  const tcp::endpoint target(target_address, static_cast<std::uint16_t>(std::atoi(argv[5])));

  options.host = argv[2];
  options.port = static_cast<std::uint16_t>(std::atoi(argv[3]));
  snitun::Client client(io.get_executor(), options);
  int exit_code = 0;

  asio::signal_set signals(io, SIGINT, SIGTERM);
  signals.async_wait([&](std::error_code error, int) {
    if (!error) client.stop();
  });

  client.set_on_channel([&](snitun::Channel channel) -> std::shared_ptr<snitun::ChannelHandler> {
    std::cout << "channel " << channel.remote_address().to_string() << std::endl;
    auto forward = std::make_shared<Forward>(io, std::move(channel));
    forward->start(target);
    return forward;
  });
  const auto ended = [&](std::error_code reason) {
    std::cout << "disconnected: " << reason.message() << std::endl;
    exit_code = reason == snitun::errc::stopped ? 0 : 1;
    signals.cancel();
  };
  client.set_on_disconnect(ended);
  client.connect(std::move(credentials), [&](std::error_code result) {
    if (result) return ended(result);
    std::cout << "connected" << std::endl;
  });

  io.run();
  return exit_code;
}
