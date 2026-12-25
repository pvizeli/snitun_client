# Driving a session

`snitun::Session` is the protocol for one connection. It does no I/O, starts no thread
and reads no clock. A driver owns the transport and calls the session; `snitun::Client`
is such a driver for standalone Asio, and `src/client/client.cpp` is the example to read.

## The loop

```cpp
session.start(now, now + 30s);          // the handshake must be done by then
// after start() and after every call below:
//   if (session.wants_write() && no write is running)  write session.next_batch(now)
//   arm one timer for session.next_deadline()

on bytes received:    session.feed(bytes, now);
on write completed:   session.batch_written(now);
on timer:             session.on_time(now);
on EOF or I/O error:  session.transport_closed();
```

- `feed` decrypts headers in place, so the buffer must be writable. Payload reaches
  `on_data` as a view of that buffer, without a copy.
- `next_batch` returns up to 64 buffers and about 256 KiB for one gather write
  (`ConstBuffer` has the layout of `struct iovec`). One batch is outstanding at a time
  and must be written whole. The buffers stay valid until `batch_written`.
- `next_deadline` changes with almost every call. Re-arm the timer after each one.
- The session ends once, with `on_end(code)`. After that every call does nothing.

## Callbacks

Callbacks run inside the call that caused them.

| Allowed inside a callback | Not allowed |
|---|---|
| `write`, `want_data`, `close`, `abort`, `stop`, `set_access_list`, the const functions | `feed`, `next_batch`, `batch_written`, `on_time`, `transport_closed`, destroying the session |

`on_close` is the last call for a channel and comes exactly once for every channel that
`on_channel` accepted, also when the session ends. `on_end` comes after every `on_close`.

A `ChannelId` is a slot index and a generation. A call with the ID of a channel that is
gone does nothing, so an ID may be kept and used late without harm.

## Closing a channel

- `close(id, drain, now)` takes no more writes, sends what is queued and then the
  `Close` frame. What is still queued after `drain` is discarded and `on_close` reports
  `errc::timeout`.
- `abort(id)` discards what is queued and sends the `Close` frame.
- In both cases `on_close` comes when the `Close` frame was written, or when the server's
  own `Close` arrives first.

## Flow control and memory

Output, per channel: `write` copies into the channel's queue. Above
`channel_output_high` the session calls `on_writable(id, false)`; below
`channel_output_low` it calls `on_writable(id, true)`. A producer that keeps writing
loses the channel at `channel_output_limit` (`errc::channel_output_limit`). Above
`output_high` over all channels every producer is told to stop.

Input: `want_data(id, false)` sends `Pause` on protocol versions 1 and 2. Data that was
already on its way still arrives and `on_data` still delivers it. If more than
`channel_input_limit` arrives for a channel after its pause, the channel is closed
(`errc::channel_overflow`). On version 0 there is no pause; only `input_limit`, the bound
over all stopped consumers, applies (`errc::budget_exceeded`).

A server that honours `Pause` and `Resume` paces the client the same way: a paused
channel keeps its queue, and the other channels go on in turn.

The defaults are in `snitun::Budgets` (`include/snitun/types.hpp`). What a session holds
besides the queues is bounded too: at most `max_channels` channels and as many pending
refusals, one ping, 16 pending pongs.

## What the session refuses

It ends the connection with `errc::protocol_error` on an unknown frame type, a control
frame with a payload, an empty `Data` frame, a payload above 4 MiB, a `New` frame for an
open channel and a `New` frame with a wrong size or address family. Frames for a channel
that is already closed are skipped, because a `Close` can cross with data in flight.

A channel is refused, with a `Close` frame and without `on_channel`, when its address is
unspecified (`0.0.0.0` or `::`), when the access list does not permit it, or when
`max_channels` are open.

## Crypto

The session gets its primitives through `snitun::Crypto`: AES-256-CBC without padding
with a state that carries over between calls, SHA-256 and random bytes.
`snitun::evp_crypto()` implements it with the EVP API of OpenSSL 3 or AWS-LC and is part
of `snitun_client::client`.
