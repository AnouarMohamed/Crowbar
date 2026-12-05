#pragma once

#include "crowbar/engine.hpp"

#include <filesystem>
#include <memory>
#include <vector>

namespace crowbar {

enum class SshHostKeyPolicy { Strict, AcceptNew };

struct SshEngineOptions {
    SshHostKeyPolicy host_key_policy = SshHostKeyPolicy::Strict;
    std::filesystem::path known_hosts;
    bool process_user_config = false;
};

enum class RdpCertificatePolicy { Strict, TrustOnFirstUse, PinnedSha256, InsecureIgnore };

struct RdpEngineOptions {
    RdpCertificatePolicy certificate_policy = RdpCertificatePolicy::Strict;
    std::filesystem::path config_path;
    std::string pinned_sha256;
};

struct OpenVpnEngineOptions {
    std::filesystem::path profile;
    bool null_tunnel = true;
    bool disable_dco = true;
};

// Factories return Operational adapters only when their upstream dependency
// is compiled in. Otherwise they return an explicit Scaffold backend whose
// authenticate() method reports BackendUnavailable, never simulated success.
std::unique_ptr<IAuthEngine> make_native_ssh_engine(SshEngineOptions options = {});
std::unique_ptr<IAuthEngine> make_native_rdp_engine(RdpEngineOptions options = {});
std::unique_ptr<IAuthEngine> make_native_openvpn_engine(OpenVpnEngineOptions options = {});

// The catalog describes both native engines and the existing process drivers.
// It is metadata only; process adapters are migrated separately.
std::vector<BackendDescriptor> backend_registry();

}  // namespace crowbar
