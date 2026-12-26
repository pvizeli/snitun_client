// SPDX-License-Identifier: MPL-2.0
#pragma once

#include <algorithm>
#include <chrono>

#include "snitun/types.hpp"

namespace snitun::detail {

/// `now + wait` for a timeout a caller configured. A negative wait counts as
/// none and one above a year as a year, so that no value overflows the clock.
inline TimePoint deadline_after(TimePoint now, std::chrono::milliseconds wait) noexcept {
  constexpr std::chrono::milliseconds longest = std::chrono::hours(24 * 365);
  return now + std::clamp(wait, std::chrono::milliseconds::zero(), longest);
}

}  // namespace snitun::detail
