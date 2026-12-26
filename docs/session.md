# Driving a session

`snitun::Session` is the protocol for one connection. It does no I/O, starts no thread
and reads no clock. A driver owns the transport and calls the session; `snitun::Client`
is such a driver for standalone Asio, and `src/client/client.cpp` is the example to read.

To embed the session without CMake, compile `src/session/*.cpp` with `include/` on the
include path. It needs C++20 and nothing else.

## The loop

```cpp
session.start(now + 30s);               // the handshake must be done by then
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
- `next_batch` returns up to 64 buffers (`Session::max_batch_buffers`) and about
  256 KiB for one gather write. Copy each `ConstBuffer` into the buffer type of your
  transport (`iovec`, `WSABUF`). One batch is outstanding at a time and must be written
  whole. The buffers stay valid until `batch_written`.
- `next_deadline` changes with almost every call. Re-arm the timer after each one.
- The session ends once, with `on_end(code)`. After that every call does nothing.

## Callbacks

Callbacks run inside the call that caused them.

| Allowed inside a callback | Not allowed |
|---|---|
| `write`, `write_owned`, `want_data`, `close`, `abort`, `stop`, `set_access_list`, the const functions | `feed`, `next_batch`, `batch_written`, `on_time`, `transport_closed`, destroying the session |

`on_close` is the last call for a channel and comes exactly once for every channel that
`on_channel` accepted, also when the session ends. `on_end` comes after every `on_close`.

A `ChannelId` is a slot index and a generation. A call with the ID of a channel that is
gone does nothing, so an ID may be kept and used late without harm. `index` is always
below `max_channels`, so a driver can keep its own per-channel state in an array of
that size.

## Closing a channel

- `close(id, drain, now)` takes no more writes, sends what is queued and then the
  `Close` frame. What is still queued after `drain` is discarded and `on_close` reports
  `errc::drain_timeout`.
- `abort(id)` discards what is queued and sends the `Close` frame.
- In both cases `on_close` comes when the `Close` frame was written, or when the server's
  own `Close` arrives first.

## Flow control and memory

### Output

`write` copies into the channel's queue. `write_owned` queues the caller's memory
instead and calls its release function exactly once: in `batch_written` when the bytes
were written, when they are discarded (abort, drain timeout, the peer's `Close`, the end
of the session), at the latest in the destructor, or before `write_owned` returns if the
channel does not take them. The release function must not call into the session. A
buffer larger than a frame (64 KiB) goes out in several frames and is released after the
last.

Whether `write_owned` is faster depends on the producer. Measured with
`bench/bench_session` (see the README): a 64 KiB piece costs about half as much as with
`write` if the producer reuses its buffers; at 1 KiB and below there is no gain; and a
producer that allocates a buffer per write is several times slower than `write`.

Above `channel_output_high` queued bytes the session calls `on_writable(id, false)`;
below `channel_output_low` it calls `on_writable(id, true)`. A producer that keeps
writing loses the channel at `channel_output_limit` (`errc::channel_output_limit`). Above
`output_high` over all channels every producer is told to stop.

These values count payload, plus what owned buffers cost. They do not count the unused
rest of the block a copied write went into: a channel can hold one partly filled block
of up to 64 KiB beyond its budget. A write takes the smallest block that holds it
(4, 16 or 64 KiB) and the next write fills the rest.

A server that sends `Pause` for a channel stops that channel's queue at once; the other
channels go on in turn.

### Input

The session does not buffer input: `on_data` hands every byte to the consumer.
`want_data(id, false)` says that the consumer cannot keep up. On protocol versions 1 and
2 a `Pause` goes out. The consumer must still take what arrives afterwards:

- a server that honours `Pause` had data on its way, on a fast link megabytes of it;
- some servers do not act on `Pause`, and version 0 has none.

The session counts the bytes a channel receives while its consumer said stop, and
forgets the count at `want_data(id, true)`.

- More than `channel_input_limit` for one channel: that channel is closed
  (`errc::channel_input_limit`).
- More than `input_limit` over all channels: the channel with the largest count is
  closed (`errc::input_limit`), then the next largest, until the sum fits. The
  channel whose data happened to cross the line is not singled out, and a channel whose
  consumer never said stop is not counted at all. So slow consumers cost their own
  channels, largest first, and the others keep theirs.

Both limits are 64 MiB by default: what a correct server can have in flight on a fast
link stays far below it, and one tunnel cannot make its consumers hold more than that in
total, however many channels it has. On protocol version 0 both defaults are 256 MiB:
`want_data(id, false)` puts nothing on the wire there, so the limit is all that ends an
upload whose consumer cannot keep up, and it should not end one that merely stalls for a
moment. A limit that is set in `Budgets` (not 0) applies on every version.

The two defaults are equal, so that one channel alone can use the whole budget and
several share it. If you set only `channel_input_limit`, the total is the larger of the
version's default and that value, so that a raised channel limit can be reached. The
consumer holds what the session counts: when a channel is closed
for one of these limits, the consumer has to drop its backlog, or the limits bound
nothing.

The defaults are in `snitun::Budgets` (`include/snitun/types.hpp`). What a session holds
besides the queues is bounded too: at most `max_channels` channels, 8192 pending
refusals, one ping, 16 pending pongs, and the free blocks. The session keeps blocks it
has used, so that the data path does not allocate: up to 1024 of 4 KiB, 1024 of 16 KiB
and 64 of 64 KiB, 24 MiB at most. It holds that much only after as many writes were
queued at once.

### Running out of memory

The constructor takes everything whose size follows from `max_channels` (about 200 KiB
for 1024 channels) and the room for pending refusals (384 KiB), and can throw `std::bad_alloc`. After that, opening, refusing and
closing channels allocates nothing, and the only memory the session asks for is blocks
for `write` and `write_owned`. If there is none, the write is not queued, not even in
part: it returns false and the channel is closed with `std::errc::not_enough_memory`.
The other channels and the session go on.

## What the session refuses

It ends the connection with `errc::protocol_error` on an unknown frame type, a control
frame with a payload, an empty `Data` frame, a payload above 4 MiB, a `New` frame for an
open channel and a `New` frame with a wrong size or address family. Frames for a channel
that is already closed are skipped, because a `Close` can cross with data in flight.

A channel is refused, with a `Close` frame and without `on_channel`, when its address is
unspecified (`0.0.0.0` or `::`), when the access list does not permit it, or when
`max_channels` are open.

Refusals never end the connection, because anyone who can reach the server can cause
them. The session remembers 8192 refusals that are not yet written, as many as one read
of 256 KiB can cause, and sends all of them with the next batch. If more arrive before that, the oldest is forgotten and counted in
`Stats::refusals_dropped`; the server then keeps that caller until its own timeout.

## Crypto

The session gets its primitives through `snitun::Crypto`: AES-256-CBC without padding
with a state that carries over between calls, SHA-256 and random bytes.
`snitun::evp_crypto()` implements it with the EVP API of OpenSSL 3 or AWS-LC and is part
of `snitun_client::client`.
