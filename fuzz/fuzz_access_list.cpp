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

unsigned width(const snitun::Address& address) { return address.family == snitun::Address::Family::v4 ? 32 : 128; }

// ::ffff:a.b.c.d stands for a.b.c.d.
bool mapped(const snitun::Address& address) {
  if (address.family != snitun::Address::Family::v6) return false;
  for (unsigned index = 0; index < 96; ++index) {
    if (bit(address, index) != (index >= 80)) return false;
  }
  return true;
}

snitun::Address ipv4_of(const snitun::Address& address) {
  snitun::Address out;
  for (unsigned i = 0; i < 4; ++i) out.bytes[i] = address.bytes[12 + i];
  return out;
}

bool contains(snitun::Network network, snitun::Address candidate) {
  if (network.prefix_length > width(network.address)) return false;
  if (mapped(network.address) && network.prefix_length >= 96) {
    network.address = ipv4_of(network.address);
    network.prefix_length -= 96;
  }
  if (mapped(candidate)) candidate = ipv4_of(candidate);
  if (network.address.family != candidate.family) return false;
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
  bool valid = true;
  for (std::size_t at = 18; at + 18 <= size; at += 18) {
    snitun::Network network;
    network.address = address_from(data + at);
    network.prefix_length = data[at + 1];  // also lengths no family has
    std::memcpy(network.address.bytes.data(), data + at + 2, 16);
    require(network.contains(candidate) == contains(network, candidate));
    require(network.valid() == (network.prefix_length <= width(network.address)));
    require(snitun::Network::make(network.address, network.prefix_length).has_value() == network.valid());
    listed = listed || contains(network, candidate);
    valid = valid && network.valid();
    list.networks.push_back(network);
  }
  require(list.valid() == valid);
  // A list with an impossible network permits nobody.
  require(list.permits(candidate) == (valid && (list.action == snitun::AccessList::Action::allow ? listed : !listed)));
  return 0;
}
