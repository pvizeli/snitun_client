// SPDX-License-Identifier: MPL-2.0
// Uses both targets: a session with the EVP crypto, and a client that is
// created and destroyed without connecting.
#include <cstdio>

#include <asio/io_context.hpp>

#include "snitun/client.hpp"
#include "snitun/evp_crypto.hpp"
#include "snitun/session.hpp"

int main() {
  // Empty credentials must be refused before anything is sent.
  if (!snitun::Session::validate(snitun::Credentials{})) {
    std::puts("empty credentials were accepted");
    return 1;
  }

  std::byte digest[32];
  const snitun::Crypto& crypto = snitun::evp_crypto();
  if (!crypto.sha256(crypto.ctx, nullptr, 0, digest) || digest[0] != std::byte{0xe3}) {
    std::puts("SHA-256 of the empty string is wrong");
    return 1;
  }

  asio::io_context io;
  snitun::Options options;
  options.host = "localhost";
  snitun::Client client(io.get_executor(), options);
  if (client.connected()) return 1;
  std::puts("ok");
  return 0;
}
