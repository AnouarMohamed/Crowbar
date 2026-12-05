#include "crowbar/native_engines.hpp"

#include "native_engine.hpp"

#include <utility>

#ifdef CROWBAR_WITH_FREERDP
#include "freerdp_engine.hpp"
#endif

namespace crowbar {

#ifndef CROWBAR_WITH_FREERDP
namespace {

BackendDescriptor rdp_descriptor() {
    return BackendDescriptor{
        "native-freerdp",
        Protocol::Rdp,
        BackendKind::Native,
        BackendState::Scaffold,
        EngineCapabilities{
            .password = true,
            .domain = true,
        },
        "scaffold only: build with FreeRDP 3.20.1 or newer to enable the native adapter",
    };
}

class NativeRdpEngine final : public detail::NativeEngineBase {
public:
    explicit NativeRdpEngine(RdpEngineOptions options)
        : NativeEngineBase(rdp_descriptor()), options_(std::move(options)) {}

protected:
    AttemptResult authenticate_native(const Attempt&, std::stop_token) override {
        return make_result(Outcome::BackendUnavailable, descriptor().detail);
    }

private:
    RdpEngineOptions options_;
};

}  // namespace
#endif

std::unique_ptr<IAuthEngine> make_native_rdp_engine(RdpEngineOptions options) {
#ifdef CROWBAR_WITH_FREERDP
    return detail::make_freerdp_engine(std::move(options));
#else
    return std::make_unique<NativeRdpEngine>(std::move(options));
#endif
}

}  // namespace crowbar
