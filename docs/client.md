# Using the client

`snitun::Client` connects to a SniTun server and hands your code the channels that the
server opens: one for every TCP connection that arrives for your hostname.

[`examples/echo.cpp`](../examples/echo.cpp) is a complete program and the best place to
start. [`tools/snitun_forward.cpp`](../tools/snitun_forward.cpp) is a longer one that
forwards every channel to a TCP address, with back-pressure in both directions.

## The parts

```cpp
asio::io_context io;
snitun::Options options;                 // host, port, timeouts; options.session: limits
options.host = "tunnel.example.org";
snitun::Client client(io.get_executor(), options);

client.set_on_channel([](snitun::Channel channel) {
  return std::make_shared<MyHandler>(std::move(channel));   // null refuses the channel
});
client.set_on_disconnect([](std::error_code ec) { /* the connection ended */ });
client.connect(std::move(credentials), [](std::error_code ec) { /* up, or the reason */ });
io.run();
```

- **`Credentials`**: the token, the AES key (32 bytes), the IV (16 bytes) and the protocol
  version (0, 1 or 2), as your token service issued them. They are moved in and wiped
  from memory when no longer needed. The library cannot wipe your own copies.
- **`ChannelHandler`**: your object for one channel. The client shares ownership of it
  until `on_close` has returned.
- **`Channel`**: a handle. It can be copied and kept; every call on a channel that is
  gone does nothing and `write` returns false.

## Threads

Every call into the client and every callback happens on the executor given to the
constructor. That executor must not run two handlers at the same time: use an
`io_context` run by one thread, or a strand. To call from another thread, post to the
executor. The executor's context must outlive the client.

Callbacks may call back into the client and the channel, including `Client::stop()` and
destroying the client.

## Connecting

`connect()` is one attempt: resolve, TCP connect and the handshake, all within
`Options::connect_timeout` (30 s). Its callback is called once, never from inside
`connect()`:

| Code | Meaning |
|---|---|
| none | the handshake is done: the client has sent its answer to the server's challenge |
| `token_invalid`, `unsupported_version` | the credentials are unusable; nothing was sent |
| `resolve_failed`, `connect_failed` | no TCP connection |
| `handshake_closed` | the server closed the connection before the client had sent its answer, for example because it rejected the token |
| `connect_timeout` | not done within `Options::connect_timeout` |
| `stopped` | `stop()` was called |
| `std::errc::operation_in_progress`, `std::errc::already_connected` | there is an attempt or a connection already; this call changed nothing |

After the tunnel is up, its end is reported once through the callback set with `set_on_disconnect`:
`connection_lost`, `ping_timeout` (no answer to a ping for 90 s), `protocol_error` (the
server sent something the protocol does not allow), `stopped`, or `crypto_failed`. Every
channel gets its `on_close` before that.

**Success does not mean that the server accepted the client.** The client's answer is
the last message of the handshake, and the server sends nothing back. A server that
turns the client away after reading it (a wrong key, or a limit on its side) closes the
connection. That shows as a successful `connect()` followed, some milliseconds later,
by the disconnect callback with `connection_lost`.

**The library does not reconnect.** A new connection usually needs a new token, and how
long to wait between attempts is the service's decision. After the callback of a failed
`connect()` or after the disconnect callback, call `connect()` again; this is allowed from inside
those callbacks.

For the wait between attempts, treat a disconnect soon after a successful `connect()`
as a failed attempt:

- Increase the wait after every failed attempt, up to a maximum, and add some
  randomness.
- Do not reset the wait when `connect()` succeeds. Reset it when the connection has
  proven itself: it stayed up for a while (a minute, say), or it carried a channel.

A service that resets on success alone reconnects in a tight loop against a server that
refuses it after the handshake.

## Channels

- `on_data(data)`: bytes from the caller. `data` is valid during the call.
- `on_writable(false)`: the channel's output queue is filling up (256 KiB). Stop
  writing. `on_writable(true)`: it drained to 64 KiB; go on. A handler that keeps writing
  regardless loses the channel at 1 MiB (`channel_output_limit`).
- `on_close(ec)`: the last call. No code: the server closed the channel, or your own
  `close()` or `abort()` completed. Otherwise the reason, for example the code that ended
  the connection. With a reason, drop what the handler still holds for its consumer and
  close the consumer; see "A consumer that is slower than the network".

No callback may throw, neither these nor the `std::function` ones given to the client:
they are called from `noexcept` code and an exception ends the program.

Running out of memory: a `write` or `write_owned` that finds no memory returns false and
closes that channel with `std::errc::not_enough_memory`; the tunnel goes on. The client
itself allocates in a few more places (the state of an asynchronous operation, the
handler object a channel callback returns, a `std::function`). If one of those fails,
the exception leaves through `io_context::run()` or ends the program, depending on where
it happens; the client does not try to continue from it.

- `write(data)` queues a copy.
- `write_owned(buffer)` queues your memory without copying it and calls
  `buffer.release(buffer.owner)` exactly once: when the bytes were written, when they are
  discarded, or before the call returns if the channel is gone. The release may run
  inside any call into the client and must not call back into it. This pays for pieces
  of some kilobytes and more, and only if the buffers are reused: allocating a buffer
  per write costs more than the copy it saves.
- `want_data(false)` tells the server to stop sending on this channel, `want_data(true)`
  to go on. See the next section.
- `close()` takes no more writes, sends what is queued, within `Options::drain_timeout`
  (30 s), and closes. `abort()` discards what is queued and closes.
- `remote_address()` is the caller's address as the server declared it. Nothing
  authenticates it.

SniTun cannot carry a TCP reset or a half-close: a channel is open or closed.

## A consumer that is slower than the network

`on_data` cannot refuse data. A handler that cannot keep up calls `want_data(false)` and
must still take what arrives afterwards:

- A server that honours the request stops within a round trip. What it had already sent
  still arrives; on a fast link that can be megabytes.
- Some servers do not act on the request, and protocol version 0 has no such request.
  Then the data keeps coming.

The client counts what arrives for a channel after `want_data(false)` and forgets the
count at `want_data(true)`. Two limits apply (`Options::session.budgets`):

- `channel_input_limit`, per channel: the channel is closed with `errc::channel_input_limit`.
- `input_limit`, over all channels: the channel with the largest count is closed with
  `errc::input_limit`, and the next largest, until the sum fits. So a few stuck consumers
  cost their own channels, not those of the others, and a consumer that never says stop
  is never closed for this.

Both are 64 MiB by default. On protocol version 0 both are 256 MiB, because there the
limit is the only thing that ends an upload its consumer cannot keep up with: the
server cannot be told to stop, so the handler holds the whole backlog, and the upload
fails once the backlog reaches the limit. A limit you set yourself applies on every
version. If you set only `channel_input_limit`, the total becomes the larger of its
default and that value, so a raised channel limit can be reached.

The two defaults are equal on purpose. One slow channel alone may use the whole budget;
several slow channels share it, so on version 0 four of them can hold 64 MiB each, or
eight of them 32 MiB each. What the tunnel can make your process hold is the total,
however many channels it has.

The limits bound what your handlers have to hold; the client itself does not buffer
input. That only works if a handler lets go of its backlog when its channel is closed:
`on_close` with `errc::channel_input_limit` or `errc::input_limit` means "drop what you have queued
for the consumer and close it", not "finish delivering it". Lower the limits if the
default is too much for your process, and expect slow consumers to lose their channel
earlier then.

## Access list

`Client::set_access_list()` restricts which caller addresses may open a channel: either
only the listed networks, or all but the listed ones. A refused caller's channel is
closed before your channel callback is asked. A channel whose declared address is `0.0.0.0` or
`::` is always refused.

- An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) stands for the IPv4 address it holds,
  as a caller and in a network.
- `Network::make(address, prefix_length)` returns nothing for a prefix longer than the
  address (33 for IPv4). A list with such a network is not valid:
  `set_access_list()` returns false and keeps the list it has. A `block` list with a
  mistyped entry would otherwise admit everyone.

## With coroutines

The client uses callbacks. To await `connect()`, wrap it with Asio's `async_initiate`:

```cpp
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

// in a coroutine on the client's executor:
co_await async_connect(client, std::move(credentials), asio::use_awaitable);
```

A failed attempt arrives as an exception of type `std::system_error`, or as a value with
`asio::as_tuple(asio::use_awaitable)`. The handler runs on the client's executor.
