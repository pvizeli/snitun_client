# Changelog

What changed for someone who builds against the library.

## Unreleased

### Changed: you have to adapt your code

- **C++23 is required**, no longer C++20. The CMake targets ask for it (`cxx_std_23`), so a
  target that links them is compiled as C++23 too. A build that compiles the sources itself
  has to set the standard.

## 2026.12.26

The first release. The list is against the first public state of the
repository, for those who already build from `main`.

### Changed: you have to adapt your code

- **Callbacks are `noexcept`.** Every method of `SessionEvents` and `ChannelHandler` is
  declared `noexcept`; overrides need the keyword. The `std::function` callbacks of
  `Client` follow the same rule: an exception that leaves any callback ends the program.
- **The error codes of a channel are named after what was exceeded.**
  `errc::channel_overflow` is now `errc::channel_input_limit`, and
  `errc::budget_exceeded` is now `errc::input_limit`: too much data arrived after the
  handler said stop, for one channel or summed over all. Too much queued output is
  `errc::channel_output_limit`, as before.
- **`errc::timeout` is split** into `errc::connect_timeout` (the attempt was not through
  the handshake in time) and `errc::drain_timeout` (a `close()` could not send what was
  queued in its drain time).
- **Every `errc` value has a fixed number**, listed in `snitun/error.hpp`.
- **`Client::on_channel` and `Client::on_disconnect` are now `set_on_channel` and
  `set_on_disconnect`.** They set a callback; the old names read like the callbacks
  themselves.
- **`Options::max_channels` and `Options::budgets` are now `Options::session`**, a
  `SessionConfig` with the same two members: `options.session.budgets`.
  `SessionConfig` moved to `snitun/types.hpp`.
- **`Stats::channels_refused` counts what the session refused** (access list,
  unspecified address, channel limit). A channel that `on_channel` turned down is
  counted in the new `Stats::channels_declined`.
- **`set_access_list` returns `bool`** (`Session` and `Client`). A list with an invalid
  network is not installed and the call returns false.
- **Output budgets count the memory a queue holds, not only the payload.** Each queued
  piece adds a small overhead, so a channel with many small writes reaches
  `channel_output_high` and `channel_output_limit` earlier than before.
- **`Budgets::channel_input_limit` and `Budgets::input_limit` default to 0**, which
  means "the default for the protocol version": 64 MiB, or 256 MiB on protocol 0, where
  the server cannot be told to pause. A value you set is used as it is. If only
  `channel_input_limit` is set, the total is the larger of the default and that value.
- **Nothing is reported for a channel before `on_channel` has returned true.** A write
  inside `on_channel` that reaches a high-water mark gets its `on_writable(false)`
  right after the callback returned, not during it.

### Changed: behaviour

- A `Ping` with a payload the client does not know is answered instead of ending the
  session.
- Refused channels no longer end the tunnel, however fast they arrive. The session
  keeps up to 8192 refusals to send, as many as one read of 256 KiB can cause; beyond that the oldest is dropped and counted in
  `Stats::refusals_dropped`.
- `write` and `write_owned` that find no memory return false and close that channel
  with `std::errc::not_enough_memory`. Nothing of such a write is queued. Opening,
  refusing and closing channels no longer allocate.
- A session or client with an unusable configuration (`max_channels` outside
  1…1,048,576, budgets that contradict each other) reports
  `std::errc::invalid_argument` from `start()` / `connect()` instead of misbehaving
  later.
- Timeouts too large for the clock count as a year instead of overflowing.
- `output_low = 0` and `channel_output_low = 0` are usable: producers go on when
  everything is written.
- `feed` before `start()` is ignored.
- The access list treats IPv4-mapped IPv6 addresses as the IPv4 address they carry. An
  invalid list permits nobody.
- The client hands the socket up to 64 buffers per write instead of 16.
- The session keeps the blocks it has used (up to 1024 of 4 KiB, 1024 of 16 KiB and 64
  of 64 KiB) instead of 16, so that many channels writing at once do not go through the
  allocator. A copied write of 4 to 16 KiB, the size of a TLS record, takes a 16 KiB
  block instead of a 64 KiB one.
- The channel table is a fixed table with a keyed hash over the whole channel ID.
  Channel IDs chosen to collide no longer slow the session down.
- `snitun_forward` drops what it still holds for its target when a channel is closed
  for an error, and closes the target.

### Fixed

- A write inside the channel callback that reached a high-water mark crashed the
  client.
- Ending a session while its first batch (the token) was being written freed memory
  that the driver's write could still read.
- When the channels that had filled the output were closed, the other channels stayed
  stopped until the next ping. The block is now lifted as soon as the bytes are gone.
- Alternating tiny copied and owned writes could hold far more memory than the output
  budgets allowed.
- A network with a prefix longer than its address made a `block` list admit everyone.

### Added

- `Session::version()`: the protocol version in use.
- `Session::validate(const SessionConfig&)`: checks a configuration without a session.
- `Session::max_batch_buffers`: the most buffers `next_batch` returns.
- `Stats::refusals_dropped`, `Stats::channels_declined`.
- `Budgets::default_input_limit`, `Budgets::default_input_limit_v0`.
- `Network::make`, `Network::valid`, `AccessList::valid`.
- `snitun/version.hpp` with `SNITUN_CLIENT_VERSION_*`.
- CMake: a top-level build without `CMAKE_BUILD_TYPE` uses `Release`.

### Documented

- A successful `connect()` means that the client has sent its answer, not that the
  server accepted it. `docs/client.md` says how to do the backoff so that a server
  that refuses after the handshake is not hammered.
- `want_data(false)` puts nothing on the wire on protocol 0; the input limits are what
  protects the client there.
- The limits bound memory only if a handler lets go of its own backlog when its channel
  is closed for an error.
