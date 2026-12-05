#pragma once

#include "crowbar/engine.hpp"

#include <string>
#include <utility>

namespace crowbar::detail {

class NativeEngineBase : public IAuthEngine {
public:
    explicit NativeEngineBase(BackendDescriptor descriptor) : descriptor_(std::move(descriptor)) {}

    const BackendDescriptor& descriptor() const noexcept override { return descriptor_; }

    AttemptResult authenticate(const Attempt& attempt, const std::stop_token stop) final {
        auto errors = validate_attempt(attempt);
        if (attempt.protocol != descriptor_.protocol) {
            errors.insert(errors.begin(), "attempt protocol does not match the selected engine");
        }
        if (!errors.empty()) {
            std::string detail;
            for (const auto& error : errors) {
                if (!detail.empty()) detail += "; ";
                detail += error;
            }
            return make_result(Outcome::InvalidAttempt, std::move(detail));
        }
        if (stop.stop_requested()) return make_result(Outcome::Cancelled, "attempt cancelled");
        return authenticate_native(attempt, stop);
    }

protected:
    virtual AttemptResult authenticate_native(const Attempt& attempt, std::stop_token stop) = 0;

    AttemptResult make_result(Outcome outcome, std::string detail = {},
                              std::optional<std::int64_t> native_code = std::nullopt,
                              bool retryable = false) const {
        return AttemptResult{outcome, descriptor_.id, std::move(detail), native_code, retryable};
    }

private:
    BackendDescriptor descriptor_;
};

}  // namespace crowbar::detail
