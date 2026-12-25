// SPDX-License-Identifier: MPL-2.0
// Compares `Network::contains` and `AccessList::permits` with a second
// implementation that goes bit by bit.
//
// Input: one byte for the action, 17 bytes for the candidate (family, address),
// then 18 bytes per network (family, prefix length, address).
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>

#include "snitun/access_list.hpp"

namespace {

void require(bool ok) {
  if (!ok) std::abort();
}

snitun::Address address_from(const std::uint8_t* bytes) {
  snitun::Address address;
  address.family = (bytes[0] & 1U) != 0 ? snitun::Address::Family::v6 : snitun::Address::Family::v4;
  std::memcpy(address.bytes.data(), bytes + 1, 16);
  return address;
}

bool bit(const snitun::Address& address, unsigned index) {
  return ((address.bytes[index / 8] >> (7 - index % 8)) & 1U) != 0;
}

bool contains(const snitun::Network& network, const snitun::Address& candidate) {
  if (network.address.family != candidate.family) return false;
  const unsigned width = candidate.family == snitun::Address::Family::v4 ? 32 : 128;
  if (network.prefix_length > width) return false;
  for (unsigned index = 0; index < network.prefix_length; ++index) {
    if (bit(network.address, index) != bit(candidate, index)) return false;
  }
  return true;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size < 18) return 0;
  snitun::AccessList list;
  list.action = (data[0] & 1U) != 0 ? snitun::AccessList::Action::block : snitun::AccessList::Action::allow;
  const snitun::Address candidate = address_from(data + 1);

  bool listed = false;
  for (std::size_t at = 18; at + 18 <= size; at += 18) {
    snitun::Network network;
    network.address = address_from(data + at);
    network.prefix_length = data[at + 1];  // also lengths no family has
    std::memcpy(network.address.bytes.data(), data + at + 2, 16);
    require(network.contains(candidate) == contains(network, candidate));
    listed = listed || contains(network, candidate);
    list.networks.push_back(network);
  }
  require(list.permits(candidate) == (list.action == snitun::AccessList::Action::allow ? listed : !listed));
  return 0;
}
