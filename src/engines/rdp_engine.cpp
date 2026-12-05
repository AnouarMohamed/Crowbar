#include "crowbar/native_engines.hpp"

#include "native_engine.hpp"

#include <utility>

namespace crowbar {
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
        "scaffold only: the FreeRDP 3.x NLA adapter is not implemented",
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

std::unique_ptr<IAuthEngine> make_native_rdp_engine(RdpEngineOptions options) {
    return std::make_unique<NativeRdpEngine>(std::move(options));
}

}  // namespace crowbar
