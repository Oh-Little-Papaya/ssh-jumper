#pragma once

#include <cstddef>
#include <limits>

namespace sshjump::security {

// Only convert to the signed lengths used by one-shot OpenSSL APIs after this check.
constexpr bool fitsOpenSslInt(std::size_t length) {
  return length <= static_cast<std::size_t>(std::numeric_limits<int>::max());
}

}  // namespace sshjump::security
