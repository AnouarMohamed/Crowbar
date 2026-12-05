#include "crowbar/native_engines.hpp"

#include <chrono>
#include <iostream>
#include <stdexcept>
#include <string>

int main(int argc, char** argv) {
    try {
        if (argc != 8 && argc != 9) {
            std::cerr << "usage: probe HOST PORT USER KNOWN_HOSTS strict|accept-new "
                         "password SECRET | key PATH [PASSPHRASE]\n";
            return 4;
        }

        crowbar::Attempt attempt;
        attempt.protocol = crowbar::Protocol::Ssh;
        attempt.host = argv[1];
        const auto port = std::stoul(argv[2]);
        if (port == 0 || port > 65535) throw std::invalid_argument("invalid test port");
        attempt.port = static_cast<std::uint16_t>(port);
        attempt.username = argv[3];
        attempt.timeout = std::chrono::seconds(4);
        attempt.credential_ref = "native-ssh-smoke";

        const std::string method = argv[6];
        if (method == "password" && argc == 8) {
            attempt.credential_kind = crowbar::CredentialKind::Password;
            attempt.secret = argv[7];
        } else if (method == "key") {
            attempt.credential_kind = crowbar::CredentialKind::PrivateKey;
            attempt.credential_file = argv[7];
            if (argc == 9) attempt.secret = argv[8];
        } else {
            throw std::invalid_argument("invalid test credential arguments");
        }

        crowbar::SshEngineOptions options;
        options.known_hosts = argv[4];
        const std::string policy = argv[5];
        if (policy == "strict") {
            options.host_key_policy = crowbar::SshHostKeyPolicy::Strict;
        } else if (policy == "accept-new") {
            options.host_key_policy = crowbar::SshHostKeyPolicy::AcceptNew;
        } else {
            throw std::invalid_argument("invalid host-key policy");
        }

        auto engine = crowbar::make_native_ssh_engine(options);
        if (engine->descriptor().state != crowbar::BackendState::Operational) {
            std::cerr << "native SSH adapter is not built\n";
            return 3;
        }
        const auto result = engine->authenticate(attempt, {});
        std::cout << crowbar::to_string(result.outcome) << '\n';
        std::cerr << result.detail;
        if (result.native_code) std::cerr << " (native code " << *result.native_code << ')';
        std::cerr << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 4;
    }
}
