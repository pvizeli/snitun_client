// SPDX-License-Identifier: MPL-2.0
#pragma once

#include <vector>

#include "snitun/types.hpp"

namespace snitun {

struct Network {
  Address address;
  unsigned prefix_length = 0;  ///< at most 32 (IPv4) or 128 (IPv6)

  /// True if `candidate` has the same family and lies inside the network.
  bool contains(const Address& candidate) const noexcept;
};

/// Which callers may open a channel. An IPv4 address is compared with IPv4
/// networks only and an IPv6 address with IPv6 networks only.
struct AccessList {
  enum class Action : std::uint8_t {
    allow,  ///< only listed networks may connect
    block,  ///< listed networks may not connect
  };

  Action action = Action::allow;
  std::vector<Network> networks;

  bool permits(const Address& candidate) const noexcept;
};

}  // namespace snitun
