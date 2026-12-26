// SPDX-License-Identifier: MPL-2.0
// A complete client: every channel gets back what it sends.
//
//   echo <server-host> <server-port> <token> <aes-key-hex> <aes-iv-hex> <protocol-version>
//
// The token, key, IV and version come from the service that issues tunnel
// credentials. A caller that reaches this program through the server is
// usually a TLS client; an echo does not answer its handshake, so this is for
// reading and for tests with a plain TCP caller, not a useful service.
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

#include <asio/io_context.hpp>
#include <asio/signal_set.hpp>

#include "snitun/client.hpp"

namespace {

class Echo final : public snitun::ChannelHandler {
 public:
  explicit Echo(snitun::Channel channel) : channel_(std::move(channel)) {}

  void on_data(std::span<const std::byte> data) noexcept override {
    // `data` is valid during this call only; write() copies it.
    channel_.write(data);
  }

  // Back-pressure. The channel's output queue is filling up (false) or has
  // drained (true). An echo's producer is its own input, so it asks the server
  // to stop and to go on sending. Data that was already on its way still
  // arrives after want_data(false) and is echoed like the rest.
  void on_writable(bool writable) noexcept override { channel_.want_data(writable); }

  // Last call. The client drops its reference to this object afterwards.
  void on_close(std::error_code ec) noexcept override {
    if (ec) std::printf("channel closed: %s\n", ec.message().c_str());
  }

 private:
  snitun::Channel channel_;
};

std::vector<std::byte> from_hex(const std::string& hex) {
  std::vector<std::byte> out;
  for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
    out.push_back(static_cast<std::byte>(std::stoi(hex.substr(i, 2), nullptr, 16)));
  }
  return out;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc != 7) {
    std::fprintf(stderr, "usage: %s <server-host> <server-port> <token> <aes-key-hex> <aes-iv-hex> <version>\n",
                 argv[0]);
    return 2;
  }
  const std::string token = argv[3];
  snitun::Credentials credentials;
  credentials.token = snitun::Secret(std::as_bytes(std::span(token)));
  credentials.aes_key = snitun::Secret(from_hex(argv[4]));
  credentials.aes_iv = snitun::Secret(from_hex(argv[5]));
  credentials.protocol_version = static_cast<unsigned>(std::atoi(argv[6]));

  // One thread runs the io_context, so no handler runs concurrently with
  // another: that is what the client requires of its executor.
  asio::io_context io;
  snitun::Options options;
  options.host = argv[1];
  options.port = static_cast<std::uint16_t>(std::atoi(argv[2]));
  snitun::Client client(io.get_executor(), options);
  int exit_code = 0;

  client.set_on_channel([](snitun::Channel channel) -> std::shared_ptr<snitun::ChannelHandler> {
    std::printf("channel from %s\n", channel.remote_address().to_string().c_str());
    return std::make_shared<Echo>(std::move(channel));  // null would refuse the channel
  });

  asio::signal_set signals(io, SIGINT, SIGTERM);
  signals.async_wait([&](std::error_code ec, int) {
    if (!ec) client.stop();
  });

  // The library does not reconnect. A service would ask for a new token here
  // and call connect() again after a pause of its choosing.
  client.set_on_disconnect([&](std::error_code ec) {
    std::printf("disconnected: %s\n", ec.message().c_str());
    exit_code = ec == snitun::errc::stopped ? 0 : 1;
    signals.cancel();
  });

  client.connect(std::move(credentials), [&](std::error_code ec) {
    if (!ec) {
      std::printf("connected\n");
      return;
    }
    std::printf("connect failed: %s\n", ec.message().c_str());
    exit_code = 1;
    signals.cancel();
  });

  io.run();
  return exit_code;
}
