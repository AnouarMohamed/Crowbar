#include "crowbar/native_engines.hpp"

#include "native_engine.hpp"

#include <utility>

#ifdef CROWBAR_WITH_LIBSSH
#include "libssh_engine.hpp"
#endif

namespace crowbar {

#ifndef CROWBAR_WITH_LIBSSH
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
        "scaffold only: build with libssh 0.11.5 or newer to enable the native adapter",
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
#endif

std::unique_ptr<IAuthEngine> make_native_ssh_engine(SshEngineOptions options) {
#ifdef CROWBAR_WITH_LIBSSH
    return detail::make_libssh_engine(std::move(options));
#else
    return std::make_unique<NativeSshEngine>(std::move(options));
#endif
}

}  // namespace crowbar
