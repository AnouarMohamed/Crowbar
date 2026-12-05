#include "crowbar/native_engines.hpp"

#include "native_engine.hpp"

#include <utility>

namespace crowbar {
namespace {

BackendDescriptor ssh_descriptor() {
    return BackendDescriptor{
        "native-libssh",
        Protocol::Ssh,
        BackendKind::Native,
        BackendState::Scaffold,
        EngineCapabilities{
            .password = true,
            .private_key = true,
            .keyboard_interactive = true,
        },
        "scaffold only: the libssh 0.12.2 adapter is not implemented",
    };
}

class NativeSshEngine final : public detail::NativeEngineBase {
public:
    explicit NativeSshEngine(SshEngineOptions options)
        : NativeEngineBase(ssh_descriptor()), options_(std::move(options)) {}

protected:
    AttemptResult authenticate_native(const Attempt&, std::stop_token) override {
        return make_result(Outcome::BackendUnavailable, descriptor().detail);
    }

private:
    SshEngineOptions options_;
};

}  // namespace

std::unique_ptr<IAuthEngine> make_native_ssh_engine(SshEngineOptions options) {
    return std::make_unique<NativeSshEngine>(std::move(options));
}

}  // namespace crowbar
