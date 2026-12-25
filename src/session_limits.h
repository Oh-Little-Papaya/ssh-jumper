#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>

namespace sshjump::detail {

constexpr std::size_t kMaxSessionOutput = std::size_t{128} * 1024;

constexpr bool canAppendOutput(std::size_t queued, std::size_t incoming) {
  return queued <= kMaxSessionOutput && incoming <= kMaxSessionOutput - queued;
}

// libssh accepts uint32_t lengths. Both write paths retain any unwritten suffix.
constexpr std::uint32_t channelWriteSize(std::size_t pending) {
  return static_cast<std::uint32_t>(std::min(pending, kMaxSessionOutput));
}

struct AssetPage {
  std::size_t index;
  std::size_t count;
  std::size_t begin;
  std::size_t end;
};

constexpr AssetPage assetPage(std::size_t size, std::size_t requested) {
  constexpr std::size_t perPage = 10;
  if (size == 0) {
    return {0, 0, 0, 0};
  }
  const auto last = (size - 1) / perPage;
  const auto index = std::min(requested, last);
  const auto begin = index * perPage;
  return {index, last + 1, begin, begin + std::min(size - begin, perPage)};
}

}  // namespace sshjump::detail
