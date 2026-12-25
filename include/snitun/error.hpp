// SPDX-License-Identifier: MPL-2.0
#pragma once

#include <system_error>
#include <type_traits>

namespace snitun {

/// Why a connect attempt, a connection or a channel ended.
enum class errc {
  resolve_failed = 1,    ///< the server name did not resolve
  connect_failed,        ///< no TCP connection
  timeout,               ///< connect deadline or a channel's drain time passed
  token_invalid,         ///< credentials malformed (checked before connecting)
  unsupported_version,   ///< protocol version is not 0, 1 or 2
  handshake_closed,      ///< the server closed during the handshake
  connection_lost,       ///< the transport ended after the handshake
  ping_timeout,          ///< no pong, or no write progress, for 90 s
  protocol_error,        ///< the server sent something the protocol forbids
  stopped,               ///< ended by the local side
  channel_overflow,      ///< the peer ignored a pause on one channel
  channel_output_limit,  ///< the producer ignored `on_writable(false)`
  channel_refused,       ///< reserved for drivers that refuse a channel
  budget_exceeded,       ///< a connection-wide memory bound was reached
  crypto_failed,         ///< the crypto provider reported an error
};

const std::error_category& error_category() noexcept;

inline std::error_code make_error_code(errc e) noexcept { return {static_cast<int>(e), error_category()}; }

}  // namespace snitun

template <>
struct std::is_error_code_enum<snitun::errc> : std::true_type {};
