// SPDX-License-Identifier: MPL-2.0
#pragma once

#include "snitun/types.hpp"

namespace snitun {

/// Crypto for a `Session` from the EVP API of OpenSSL or AWS-LC. `Client` uses
/// it; a driver of its own `Session` may too.
const Crypto& evp_crypto() noexcept;

}  // namespace snitun
