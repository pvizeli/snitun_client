// SPDX-License-Identifier: MPL-2.0
#pragma once

#include <optional>
#include <vector>

#include "snitun/types.hpp"

namespace snitun {

struct Network {
  Address address;
  unsigned prefix_length = 0;  ///< at most 32 (IPv4) or 128 (IPv6)

  /// The network, or nothing if the prefix is longer than the address.
  static std::optional<Network> make(const Address& address, unsigned prefix_length) noexcept;
  /// False if the prefix is longer than the address.
  bool valid() const noexcept;
  /// True if `candidate` lies inside the network. Never true for a network
  /// that is not valid.
  bool contains(const Address& candidate) const noexcept;
};

/// Which callers may open a channel. An IPv4 address is compared with IPv4
/// networks only and an IPv6 address with IPv6 networks only. An IPv4-mapped
/// IPv6 address (`::ffff:a.b.c.d`), in a network or as a caller, stands for
/// the IPv4 address it holds.
///
/// A list with a network that is not valid permits nobody, whatever its
/// action: a mistyped entry in a `block` list must not open the door.
/// `Session::set_access_list` and `Client::set_access_list` do not take such
/// a list.
struct AccessList {
  enum class Action : std::uint8_t {
    allow,  ///< only listed networks may connect
    block,  ///< listed networks may not connect
  };

  Action action = Action::allow;
  std::vector<Network> networks;

  /// True if every network is valid.
  bool valid() const noexcept;
  bool permits(const Address& candidate) const noexcept;
};

}  // namespace snitun
