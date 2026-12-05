#pragma once

#include "crowbar/native_engines.hpp"

#include <cstdint>
#include <memory>

namespace crowbar::detail {

struct RdpErrorClassification {
    Outcome outcome;
    bool retryable;
};

RdpErrorClassification classify_rdp_error(std::uint32_t error) noexcept;
std::unique_ptr<IAuthEngine> make_freerdp_engine(RdpEngineOptions options);

}  // namespace crowbar::detail
