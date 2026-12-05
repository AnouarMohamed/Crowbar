#include "crowbar/native_engines.hpp"

#include "native_engine.hpp"

#include <utility>

namespace crowbar {
namespace {

BackendDescriptor openvpn_descriptor() {
    return BackendDescriptor{
        "native-openvpn3",
        Protocol::OpenVpn,
        BackendKind::Native,
        BackendState::Scaffold,
        EngineCapabilities{
            .password = true,
            .authentication_without_tunnel = true,
        },
        "scaffold only: the OpenVPN 3 Core null-TUN adapter is not implemented",
    };
}

class NativeOpenVpnEngine final : public detail::NativeEngineBase {
public:
    explicit NativeOpenVpnEngine(OpenVpnEngineOptions options)
        : NativeEngineBase(openvpn_descriptor()), options_(std::move(options)) {}

protected:
    AttemptResult authenticate_native(const Attempt&, std::stop_token) override {
        return make_result(Outcome::BackendUnavailable, descriptor().detail);
    }

private:
    OpenVpnEngineOptions options_;
};

}  // namespace

std::unique_ptr<IAuthEngine> make_native_openvpn_engine(OpenVpnEngineOptions options) {
    return std::make_unique<NativeOpenVpnEngine>(std::move(options));
}

}  // namespace crowbar
