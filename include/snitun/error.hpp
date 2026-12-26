// SPDX-License-Identifier: MPL-2.0
#pragma once

#include <system_error>
#include <type_traits>

namespace snitun {

/// Why a connect attempt, a connection or a channel ended. The numbers are
/// part of the API: a value keeps its number, and new values get new ones.
enum class errc {
  // A connect attempt
  resolve_failed = 1,       ///< the server name did not resolve
  connect_failed = 2,       ///< no TCP connection
  connect_timeout = 3,      ///< not connected and through the handshake by the deadline
  token_invalid = 4,        ///< credentials malformed (checked before connecting)
  unsupported_version = 5,  ///< protocol version is not 0, 1 or 2
  handshake_closed = 6,     ///< the server closed during the handshake
  // A connection
  connection_lost = 7,  ///< the transport ended after the handshake
  ping_timeout = 8,     ///< no pong, or no write progress, for 90 s
  protocol_error = 9,   ///< the server sent something the protocol forbids
  stopped = 10,         ///< ended by the local side
  crypto_failed = 11,   ///< the crypto provider reported an error
  // A channel, named after the value of `Budgets` or the time that was exceeded
  channel_input_limit = 12,   ///< too much data arrived after the consumer said stop
  input_limit = 13,           ///< the same, summed over all channels with such consumers
  channel_output_limit = 14,  ///< the producer ignored `on_writable(false)`
  drain_timeout = 15,         ///< `close()` could not send what was queued in its drain time
};

const std::error_category& error_category() noexcept;

inline std::error_code make_error_code(errc e) noexcept { return {static_cast<int>(e), error_category()}; }

}  // namespace snitun

template <>
struct std::is_error_code_enum<snitun::errc> : std::true_type {};
