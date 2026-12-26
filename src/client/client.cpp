// SPDX-License-Identifier: MPL-2.0
#include "snitun/client.hpp"

#include <array>
#include <utility>
#include <vector>

#include <asio/buffer.hpp>
#include <asio/connect.hpp>
#include <asio/ip/tcp.hpp>
#include <asio/post.hpp>
#include <asio/steady_timer.hpp>

#include "snitun/evp_crypto.hpp"
#include "snitun/session.hpp"
#include "write_batch.hpp"

namespace snitun {
namespace detail {

namespace {

constexpr std::size_t read_buffer_size = 256 * 1024;

}  // namespace

struct ClientImpl {
  ClientImpl(asio::any_io_executor ex, Options opts) : executor(std::move(ex)), options(std::move(opts)) {}

  Attempt* live(std::uint64_t attempt) const noexcept;

  asio::any_io_executor executor;
  Options options;
  Client::Accept accept;
  std::function<void(std::error_code)> disconnect;
  std::function<void(std::error_code)> connect_done;
  std::optional<AccessList> access;
  std::shared_ptr<Attempt> current;
  std::uint64_t attempts = 0;
  bool destroyed = false;
  Stats last_stats;
};

// One connect() and the connection that follows from it. Every asynchronous
// operation holds its attempt, so a completion that arrives after the attempt
// ended finds `finished` set and touches nothing of a later attempt. The
// attempt also owns the read buffer and, through the session, the blocks of a
// write in flight, which keeps them valid until those operations complete.
struct Attempt final : SessionEvents, std::enable_shared_from_this<Attempt> {
  Attempt(std::shared_ptr<ClientImpl> owner, std::uint64_t number)
      : impl(std::move(owner)), id(number), resolver(impl->executor), socket(impl->executor), timer(impl->executor) {}

  // Counts session calls on the stack. Output is written when the outermost
  // one returns, so everything a callback queued goes out as one batch. The
  // session counts its own calls the same way for its own deferred work; the
  // two stay separate because this one ends with socket I/O, which the
  // session does not know about.
  struct Call {
    explicit Call(Attempt& attempt) noexcept : attempt_(attempt) { ++attempt_.depth; }
    ~Call() { --attempt_.depth; }
    Call(const Call&) = delete;
    Call& operator=(const Call&) = delete;
    Attempt& attempt_;
  };

  void start(Credentials given) {
    credentials = std::move(given);
    connect_deadline = deadline_after(Clock::now(), impl->options.connect_timeout);
    arm();
    resolver.async_resolve(
        impl->options.host, std::to_string(impl->options.port),
        [self = shared_from_this()](std::error_code ec, const asio::ip::tcp::resolver::results_type& results) {
          if (self->finished) return;
          if (ec) return self->finish(errc::resolve_failed);
          self->connect(results);
        });
  }

  void connect(const asio::ip::tcp::resolver::results_type& results) {
    asio::async_connect(socket, results,
                        [self = shared_from_this()](std::error_code ec, const asio::ip::tcp::endpoint&) {
                          if (self->finished) return;
                          if (ec) return self->finish(errc::connect_failed);
                          self->begin_session();
                        });
  }

  void begin_session() {
    std::error_code ignored;
    socket.set_option(asio::ip::tcp::no_delay(true), ignored);
    SessionConfig config;
    config.max_channels = impl->options.max_channels;
    config.budgets = impl->options.budgets;
    session = std::make_unique<Session>(config, std::move(credentials), evp_crypto(), *this);
    session->set_access_list(impl->access);
    if (const std::error_code ec = session->start(connect_deadline)) return finish(ec);
    read_buffer.reset(new std::byte[read_buffer_size]);
    read();
    pump();
  }

  void read() {
    socket.async_read_some(asio::buffer(read_buffer.get(), read_buffer_size),
                           [self = shared_from_this()](std::error_code ec, std::size_t size) {
                             if (self->finished) return;
                             {
                               Call call(*self);
                               if (ec) {
                                 self->session->transport_closed();
                               } else {
                                 self->session->feed({self->read_buffer.get(), size}, Clock::now());
                               }
                             }
                             if (self->finished) return;
                             self->pump();
                             self->read();
                           });
  }

  void pump() {
    if (finished || depth != 0) return;
    flush();
    if (!finished) arm();
  }

  void flush() {
    if (writing || session == nullptr || !session->wants_write()) return;
    std::size_t count = 0;
    {
      Call call(*this);  // a failing crypto provider ends the session in here
      for (const ConstBuffer& buffer : session->next_batch(Clock::now())) {
        write_buffers[count++] = asio::const_buffer(buffer.data, buffer.size);
      }
    }
    if (count == 0 || finished) return;
    writing = true;
    write_batch(socket, write_buffers.data(), write_buffers.data() + count,
                [self = shared_from_this()](std::error_code ec) {
                  self->writing = false;
                  if (self->finished) return;
                  {
                    Call call(*self);
                    if (ec) {
                      self->session->transport_closed();
                    } else {
                      self->session->batch_written(Clock::now());
                    }
                  }
                  self->pump();
                });
  }

  void arm() {
    const std::optional<TimePoint> wanted = session != nullptr ? session->next_deadline() : connect_deadline;
    if (wanted == armed) return;
    armed = wanted;
    if (!wanted) {
      timer.cancel();
      return;
    }
    timer.expires_at(*wanted);
    timer.async_wait([self = shared_from_this()](std::error_code ec) {
      if (ec || self->finished) return;
      self->armed.reset();
      if (self->session == nullptr) return self->finish(errc::connect_timeout);
      {
        Call call(*self);
        self->session->on_time(Clock::now());
      }
      self->pump();
    });
  }

  void shutdown() {
    if (finished) return;
    if (session == nullptr) return finish(errc::stopped);
    {
      Call call(*this);
      session->stop();
    }
  }

  // The end of the attempt: before a session exists, or from Session::on_end.
  // noexcept like the session callbacks: a user callback that throws from here
  // ends the program at this point, not somewhere inside the executor. The
  // same goes for Asio running out of memory in post().
  // NOLINTNEXTLINE(bugprone-exception-escape): ending the program is the contract
  void finish(std::error_code ec) noexcept {
    if (std::exchange(finished, true)) return;
    if (session != nullptr) impl->last_stats = session->stats();
    std::error_code ignored;
    resolver.cancel();
    timer.cancel();
    socket.close(ignored);
    handlers.clear();
    if (impl->current.get() == this) {
      // This function may run deep inside a session call. The attempt, and the
      // session with it, is released from the executor, after that call has
      // returned.
      asio::post(impl->executor, [self = std::move(impl->current)] {});
      impl->current.reset();
    }
    if (impl->destroyed) return;
    if (!connected) {
      if (auto done = std::exchange(impl->connect_done, {})) done(ec);
    } else if (auto callback = impl->disconnect) {
      callback(ec);
    }
  }

  // --- SessionEvents ---
  void on_established() noexcept override {
    connected = true;
    if (impl->destroyed) return;
    if (auto done = std::exchange(impl->connect_done, {})) done({});
  }

  bool on_channel(ChannelId channel, const Address&) noexcept override {
    if (impl->destroyed || !impl->accept) return false;
    Channel handle_;
    handle_.impl_ = impl;
    handle_.attempt_ = id;
    handle_.id_ = channel;
    const Client::Accept accept = impl->accept;  // the callback may replace it
    std::shared_ptr<ChannelHandler> handler = accept(std::move(handle_));
    if (handler == nullptr) return false;
    if (handlers.size() <= channel.index) handlers.resize(channel.index + 1);
    handlers[channel.index] = std::move(handler);
    return true;
  }

  // A handler is released only in on_close and in finish(). The session never
  // runs either while another callback of that channel is on the stack, so the
  // raw pointer stays valid for the length of the call without touching the
  // reference count for every chunk.
  ChannelHandler* handler_of(ChannelId channel) const noexcept {
    return !impl->destroyed && channel.index < handlers.size() ? handlers[channel.index].get() : nullptr;
  }

  void on_data(ChannelId channel, std::span<const std::byte> data) noexcept override {
    if (ChannelHandler* handler = handler_of(channel)) handler->on_data(data);
  }

  void on_writable(ChannelId channel, bool writable) noexcept override {
    if (ChannelHandler* handler = handler_of(channel)) handler->on_writable(writable);
  }

  void on_close(ChannelId channel, std::error_code ec) noexcept override {
    const std::shared_ptr<ChannelHandler> handler = std::move(handlers[channel.index]);
    handlers[channel.index].reset();
    if (!impl->destroyed && handler != nullptr) handler->on_close(ec);
  }

  void on_end(std::error_code ec) noexcept override { finish(ec); }

  // Calls `use(session)` for a channel of the connection that is still up and
  // writes what that produced. False if the channel's connection is gone.
  template <typename Use>
  static bool with_session(const Channel& channel, Use use) {
    Attempt* attempt = channel.impl_ != nullptr ? channel.impl_->live(channel.attempt_) : nullptr;
    if (attempt == nullptr) return false;
    bool result;
    {
      Call call(*attempt);
      result = use(*attempt->session, channel.id_);
    }
    attempt->pump();
    return result;
  }

  std::shared_ptr<ClientImpl> impl;
  const std::uint64_t id;
  asio::ip::tcp::resolver resolver;
  asio::ip::tcp::socket socket;
  asio::steady_timer timer;
  Credentials credentials;
  TimePoint connect_deadline{};
  std::optional<TimePoint> armed;
  std::unique_ptr<Session> session;
  std::unique_ptr<std::byte[]> read_buffer;
  std::array<asio::const_buffer, Session::max_batch_buffers> write_buffers;
  std::vector<std::shared_ptr<ChannelHandler>> handlers;
  unsigned depth = 0;
  bool finished = false;
  bool connected = false;
  bool writing = false;
};

Attempt* ClientImpl::live(std::uint64_t attempt) const noexcept {
  Attempt* found = current.get();
  if (found == nullptr || found->id != attempt || found->finished || found->session == nullptr) return nullptr;
  return found;
}

}  // namespace detail

using detail::Attempt;

// --- Channel -----------------------------------------------------------------

asio::ip::address Channel::remote_address() const {
  Attempt* attempt = impl_ != nullptr ? impl_->live(attempt_) : nullptr;
  const std::optional<Address> address = attempt != nullptr ? attempt->session->remote_address(id_) : std::nullopt;
  if (!address) return {};
  if (address->family == Address::Family::v4) {
    return asio::ip::address_v4({address->bytes[0], address->bytes[1], address->bytes[2], address->bytes[3]});
  }
  return asio::ip::address_v6(address->bytes);
}

bool Channel::write(std::span<const std::byte> data) {
  return Attempt::with_session(*this, [&](Session& session, ChannelId id) { return session.write(id, data); });
}

bool Channel::write_owned(OwnedBuffer buffer) {
  bool reached = false;
  const bool taken = Attempt::with_session(*this, [&](Session& session, ChannelId id) {
    reached = true;
    return session.write_owned(id, buffer);
  });
  // Nobody took the buffer if the connection is gone.
  if (!reached && buffer.release != nullptr) buffer.release(buffer.owner);
  return taken;
}

void Channel::want_data(bool wanted) {
  Attempt::with_session(*this, [&](Session& session, ChannelId id) {
    session.want_data(id, wanted);
    return true;
  });
}

void Channel::close() {
  Attempt::with_session(*this, [&](Session& session, ChannelId id) {
    session.close(id, impl_->options.drain_timeout, Clock::now());
    return true;
  });
}

void Channel::abort() {
  Attempt::with_session(*this, [&](Session& session, ChannelId id) {
    session.abort(id);
    return true;
  });
}

// --- Client ------------------------------------------------------------------

Client::Client(asio::any_io_executor executor, Options options)
    : impl_(std::make_shared<detail::ClientImpl>(std::move(executor), std::move(options))) {}

// NOLINTNEXTLINE(bugprone-exception-escape): out of memory in post() ends the program
Client::~Client() {
  impl_->destroyed = true;
  // The callbacks may own what keeps the user's objects alive; they are
  // released from the executor, not here, because one of them may be running.
  asio::post(impl_->executor, [accept = std::move(impl_->accept), disconnect = std::move(impl_->disconnect),
                               done = std::move(impl_->connect_done)] {});
  impl_->accept = nullptr;
  impl_->disconnect = nullptr;
  impl_->connect_done = nullptr;
  if (const std::shared_ptr<Attempt> attempt = impl_->current) attempt->shutdown();
}

void Client::on_channel(Accept accept) { impl_->accept = std::move(accept); }

void Client::on_disconnect(std::function<void(std::error_code)> callback) { impl_->disconnect = std::move(callback); }

void Client::connect(Credentials credentials, std::function<void(std::error_code)> done) {
  std::error_code refused;
  if (impl_->current != nullptr) {
    refused = std::make_error_code(impl_->current->connected ? std::errc::already_connected
                                                             : std::errc::operation_in_progress);
  } else {
    SessionConfig config;
    config.max_channels = impl_->options.max_channels;
    config.budgets = impl_->options.budgets;
    refused = Session::validate(config);
    if (!refused) refused = Session::validate(credentials);
  }
  if (refused) {
    // Not from inside connect(), and not after the client is gone.
    asio::post(impl_->executor, [impl = impl_, done = std::move(done), refused]() noexcept {
      if (!impl->destroyed && done) done(refused);
    });
    return;
  }
  impl_->connect_done = std::move(done);
  impl_->current = std::make_shared<Attempt>(impl_, ++impl_->attempts);
  impl_->current->start(std::move(credentials));
}

void Client::stop() {
  if (const std::shared_ptr<Attempt> attempt = impl_->current) attempt->shutdown();
}

bool Client::set_access_list(std::optional<AccessList> list) {
  if (list && !list->valid()) return false;
  impl_->access = std::move(list);
  if (impl_->current != nullptr && impl_->current->session != nullptr) {
    impl_->current->session->set_access_list(impl_->access);
  }
  return true;
}

bool Client::connected() const noexcept { return impl_->current != nullptr && impl_->current->connected; }

Stats Client::stats() const noexcept {
  if (impl_->current != nullptr && impl_->current->session != nullptr) return impl_->current->session->stats();
  return impl_->last_stats;
}

}  // namespace snitun
