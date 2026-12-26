# snitun_client

A C++20 client for the [SniTun](https://github.com/NabuCasa/snitun) tunnel protocol. It
connects out to a SniTun server, and the server hands it the TCP connections that arrive
for the client's hostname, as channels over that one connection.

It works with any server that follows the SniTun protocol, versions 0, 1 and 2, with the
`aes-cbc` cipher.

A version is the date of its release, for example `2026.12.26`, and `2026.12.26.1` for a
second one on that day. It says nothing about compatibility: [`CHANGELOG.md`](CHANGELOG.md)
lists what you have to adapt.

## Two libraries

| Target | What it is | Needs |
|---|---|---|
| `snitun_client::session` | The protocol as a state machine without I/O: you feed it the bytes you received, write the bytes it hands you and tell it the time. | C++20 |
| `snitun_client::client` | Runs a session on a TCP connection. | standalone [Asio](https://think-async.com/Asio/), libcrypto (OpenSSL 3 or AWS-LC) |

- [`docs/client.md`](docs/client.md): using the client, with a complete example.
- [`docs/session.md`](docs/session.md): driving a session yourself, the callback rules
  and the memory bounds.
- The headers in `include/snitun/` document each call. `snitun/version.hpp` has the
  version.

## Example

```cpp
#include <asio/io_context.hpp>
#include <snitun/client.hpp>

struct Echo final : snitun::ChannelHandler {
  explicit Echo(snitun::Channel channel) : channel(std::move(channel)) {}
  void on_data(std::span<const std::byte> data) noexcept override { channel.write(data); }
  void on_writable(bool) noexcept override {}
  void on_close(std::error_code) noexcept override {}
  snitun::Channel channel;
};

int main() {
  asio::io_context io;
  snitun::Options options;
  options.host = "tunnel.example.org";
  snitun::Client client(io.get_executor(), options);

  client.set_on_channel([](snitun::Channel channel) { return std::make_shared<Echo>(std::move(channel)); });
  client.set_on_disconnect([](std::error_code ec) { /* get a new token, connect again */ });

  snitun::Credentials credentials;  // token, AES key, IV and version from your token service
  client.connect(std::move(credentials), [](std::error_code ec) { /* empty: the tunnel is up */ });
  io.run();
}
```

A real handler stops writing when `on_writable(false)` arrives and calls
`Channel::want_data(false)` while it cannot take more input; the echo above does neither.
[`examples/echo.cpp`](examples/echo.cpp) is the complete program, and
`tools/snitun_forward.cpp` forwards every channel to a TCP address.

What the library leaves to you:

- **Pacing.** The client sends as fast as the connection takes it. The `throttling`
  value that a token service may hand out is not used.
- **Tokens.** It takes the token, key and IV as they are and does not fetch or renew them.
- **Reconnecting.** One `connect()` is one attempt. After the disconnect callback you decide when
  to connect again and with which token.
- **TLS.** A channel carries the bytes of the caller's connection, normally a TLS
  handshake for your hostname. Terminating it is your part.
- **The caller's address.** `Channel::remote_address()` is what the server declared.
  Nothing authenticates it, so trust it as far as you trust the server.

All calls and callbacks of a `Client` happen on its executor, which must not run handlers
concurrently: one thread, or a strand.

## Build

```sh
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build
```

CMake 3.24 or newer. Built on its own without `CMAKE_BUILD_TYPE`, the project uses
`Release`. OpenSSL is found with `find_package(OpenSSL)`. Asio is taken from a
package that provides `asio::asio` if there is one; otherwise version 1.40.0 is
downloaded and checked against a pinned hash.

| Option | Default | Meaning |
|---|---|---|
| `SNITUN_CLIENT_BUILD_CLIENT` | `ON` | Build `snitun_client::client`. `OFF` leaves the session, which needs neither Asio nor libcrypto. |
| `SNITUN_CLIENT_ASIO_TARGET` | empty | An existing target that provides standalone Asio. |
| `SNITUN_CLIENT_CRYPTO_TARGET` | empty | An existing target that provides the OpenSSL EVP API. |
| `SNITUN_CLIENT_BUILD_TESTS` | `ON` at top level | Tests, the example, the benchmark and `snitun_forward`. They need libcrypto, also the session's, so they are built only together with the client. |
| `SNITUN_CLIENT_INSTALL` | `ON` at top level | Install rules. |
| `SNITUN_CLIENT_WERROR` | `OFF` | Warnings are errors. |
| `SNITUN_CLIENT_SANITIZE` | empty | Sanitizers for the whole build, for example `address,undefined`. |
| `SNITUN_CLIENT_FUZZ` | `OFF` | Build the libFuzzer targets (Clang). |

As a subproject, with the parent's own Asio and libcrypto:

```cmake
set(SNITUN_CLIENT_ASIO_TARGET my_asio)
set(SNITUN_CLIENT_CRYPTO_TARGET my_crypto)
add_subdirectory(snitun_client)
target_link_libraries(app PRIVATE snitun_client::client)
```

Installed:

```cmake
find_package(snitun_client CONFIG REQUIRED)
target_link_libraries(app PRIVATE snitun_client::client)
```

The installed package looks for Asio again on the machine that uses it. If no package
provides `asio::asio`, set `SNITUN_CLIENT_ASIO_INCLUDE_DIR` to the directory that holds
`asio.hpp`. `tests/consumer/` is a small project that is built both ways in CI.

Only standalone Asio is supported, not Boost.Asio.

## Tests

- `tests/unit/`: the session against a test-side server codec with a manual clock, the
  same with every input split at random points, a check that the data path does not
  allocate, and the client against a scripted server on the loopback interface. CI runs
  them under AddressSanitizer and UndefinedBehaviorSanitizer. The session has no threads
  of its own; the client's name lookup does, so the client tests also run under
  ThreadSanitizer.
- `fuzz/`: libFuzzer targets for the session and the access list, with a small corpus
  in `fuzz/corpus/`. `fuzz/CMakeLists.txt` says how to run them.
- `bench/bench_session`: a micro benchmark of the session's data path without sockets,
  for comparing two builds on one machine, with 1 to 1000 open channels. It runs for
  about 40 s.
- `tests/interop/`: the client against the reference Python server, which runs as a
  separate process. Needs Python 3.13 or newer:

  ```sh
  python -m venv .venv && . .venv/bin/activate
  pip install -r tests/interop/requirements.txt
  SNITUN_FORWARD=$PWD/build/tools/snitun_forward python -m pytest tests/interop
  ```

## Licence

[MPL-2.0](LICENSE). `PROVENANCE.md` says what the implementation was written from.
