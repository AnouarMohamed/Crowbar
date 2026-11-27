#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace crowbar {

constexpr std::size_t kMaxTargets = 65536;

// Expand one IPv4 address, CIDR block, inclusive address range, or wildcard.
std::vector<std::string> expand_target(const std::string& expression,
                                       std::size_t limit = kMaxTargets);

// Expand multiple comma-separated expressions and remove duplicate addresses
// while preserving their first-seen order.
std::vector<std::string> expand_targets(const std::vector<std::string>& expressions,
                                        std::size_t limit = kMaxTargets);

}  // namespace crowbar
