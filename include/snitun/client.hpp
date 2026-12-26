// SPDX-License-Identifier: MPL-2.0
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <system_error>

#include <asio/any_io_executor.hpp>
#include <asio/ip/address.hpp>

#include "snitun/access_list.hpp"
#include "snitun/error.hpp"
#include "snitun/types.hpp"

namespace snitun {

struct Options {
  std::string host;
  std::uint16_t port = 443;
  /// Resolve, connect and handshake together. For both timeouts a negative
  /// value counts as none and one above a year as a year.
  std::chrono::milliseconds connect_timeout{30'000};
  /// How long `Channel::close()` may take to send what is queued.
  std::chrono::milliseconds drain_timeout{30'000};
  /// The channel limit and the memory bounds. `connect()` checks them.
  SessionConfig session;
};

class Client;
namespace detail {
struct ClientImpl;
struct Attempt;
}  // namespace detail

/// Handle of one channel. Copyable; may outlive the channel and the client.
/// Every call on a channel that is gone does nothing. Calls are made on the
/// client's executor.
class Channel {
 public:
  Channel() noexcept = default;

  /// The caller's address as the server declared it. Unspecified if the
  /// channel is gone.
  asio::ip::address remote_address() const;
  /// Queues a copy of `data`. False: the channel is gone or closing.
  bool write(std::span<const std::byte> data);
  /// Queues `buffer` without copying it; see `OwnedBuffer` for when it is
  /// released. Worth it for large pieces from a producer that reuses its
  /// buffers; a small piece is cheaper to copy.
  bool write_owned(OwnedBuffer buffer);
  /// Tells the server to stop (`false`) or go on (`true`) sending. Data already
  /// on its way still arrives and must be taken. On protocol version 0 nothing
  /// is sent, because that version cannot tell the server; see docs/client.md.
  void want_data(bool wanted);
  /// Sends what is queued, bounded by `Options::drain_timeout`, then closes.
  void close();
  /// Discards what is queued and closes.
  void abort();

 private:
  friend struct detail::Attempt;
  std::shared_ptr<detail::ClientImpl> impl_;
  std::uint64_t attempt_ = 0;
  ChannelId id_{};
};

/// Receives the events of one channel. The client shares ownership until
/// `on_close` has returned. Callbacks run on the client's executor and may call
/// into the channel and the client, including `Client::stop()` and destroying
/// the client.
///
/// The callbacks are `noexcept`: an exception that escapes one ends the program
/// (`std::terminate`). The client is in the middle of its work when it calls
/// them, so it could not go on in a defined state.
class ChannelHandler {
 public:
  virtual ~ChannelHandler() = default;
  /// `data` is valid during the call.
  virtual void on_data(std::span<const std::byte> data) noexcept = 0;
  /// The producer should stop writing (`false`) or may go on (`true`).
  virtual void on_writable(bool writable) noexcept = 0;
  /// Last call. An empty code: the server closed the channel, or a local
  /// `close()`/`abort()` completed.
  ///
  /// With a code the channel failed, and the handler should drop what it
  /// still holds for its consumer and close the consumer. The client does not
  /// buffer input, so its input limits (`errc::channel_input_limit`, `errc::input_limit`)
  /// bound memory only if the handler lets go of its own backlog then.
  virtual void on_close(std::error_code ec) noexcept = 0;
};

/// A SniTun client for one tunnel on a standalone-Asio executor.
///
/// All calls and callbacks happen on the executor given at construction, which
/// must not run handlers concurrently (one thread, or a strand) and whose
/// execution context must outlive the client. One `connect()` is one attempt;
/// there is no automatic reconnect. After the attempt or the connection ended,
/// `connect()` may be called again. docs/client.md has the details.
///
/// The callbacks given as `std::function` (`set_on_channel`,
/// `set_on_disconnect`, the one of `connect`) must not throw either. Their type cannot say so, but the
/// client calls them from `noexcept` code: an exception ends the program
/// (`std::terminate`), as for `ChannelHandler`.
class Client {
 public:
  /// Returns the handler for a new channel, or null to refuse it.
  using Accept = std::function<std::shared_ptr<ChannelHandler>(Channel)>;

  Client(asio::any_io_executor executor, Options options);
  /// Ends everything without further callbacks.
  ~Client();
  Client(const Client&) = delete;
  Client& operator=(const Client&) = delete;

  /// Sets the callback that is asked for every new channel. Without one, or
  /// with an empty one, every channel is refused.
  void set_on_channel(Accept accept);
  /// Sets the callback that is called once when an established connection
  /// ends.
  void set_on_disconnect(std::function<void(std::error_code)> callback);
  /// Starts one attempt. `done` is called once, never from inside `connect()`:
  /// with an empty code when the handshake is done, otherwise with the reason.
  /// An empty code does not say that the server accepted the client: a server
  /// that refuses it after the handshake closes the connection, which the
  /// disconnect callback reports right after. docs/client.md says what that means
  /// for the wait between attempts.
  /// While an attempt or a connection exists, another `connect()` fails with
  /// `std::errc::operation_in_progress` or `std::errc::already_connected` and
  /// changes nothing. An unusable `Options::session` fails with
  /// `std::errc::invalid_argument`.
  void connect(Credentials credentials, std::function<void(std::error_code)> done);
  /// Ends the attempt (`done` gets `errc::stopped`) or the connection
  /// (the disconnect callback gets it; every channel gets `on_close` first). Output
  /// that is still queued is discarded. Does nothing if there is neither.
  void stop();
  /// Applies to channels opened from now on. Empty: every caller is admitted.
  /// False, and nothing changes, if the list is not valid (see `AccessList`).
  bool set_access_list(std::optional<AccessList> list);
  bool connected() const noexcept;
  Stats stats() const noexcept;

 private:
  std::shared_ptr<detail::ClientImpl> impl_;
};

}  // namespace snitun
