#include "crowbar/native_engines.hpp"

namespace crowbar {

std::vector<BackendDescriptor> backend_registry() {
    std::vector<BackendDescriptor> descriptors;
    descriptors.reserve(7);

    const auto ssh = make_native_ssh_engine();
    const auto rdp = make_native_rdp_engine();
    const auto openvpn = make_native_openvpn_engine();
    descriptors.push_back(ssh->descriptor());
    descriptors.push_back(rdp->descriptor());
    descriptors.push_back(openvpn->descriptor());

#ifdef _WIN32
    constexpr BackendState process_state = BackendState::Unavailable;
    const std::string process_detail = "the legacy POSIX process driver is unavailable on Windows";
#else
    constexpr BackendState process_state = BackendState::Operational;
    const std::string process_detail = "operational through the legacy CLI; engine adapter pending";
#endif

    descriptors.push_back(BackendDescriptor{
        "process-openssh", Protocol::Ssh, BackendKind::Process, process_state,
        EngineCapabilities{.private_key = true}, process_detail});
    descriptors.push_back(BackendDescriptor{
        "process-freerdp", Protocol::Rdp, BackendKind::Process, process_state,
        EngineCapabilities{.password = true}, process_detail});
    descriptors.push_back(BackendDescriptor{
        "process-openvpn", Protocol::OpenVpn, BackendKind::Process, process_state,
        EngineCapabilities{.password = true}, process_detail});
    descriptors.push_back(BackendDescriptor{
        "process-vncviewer", Protocol::Vnc, BackendKind::Process, process_state,
        EngineCapabilities{.password_file = true}, process_detail});
    return descriptors;
}

}  // namespace crowbar
