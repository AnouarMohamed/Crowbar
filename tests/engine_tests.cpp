#include "crowbar/native_engines.hpp"

#include <iostream>
#include <memory>
#include <stdexcept>
#include <stop_token>
#include <string>
#include <vector>

namespace {

void expect(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

crowbar::Attempt password_attempt(crowbar::Protocol protocol) {
    crowbar::Attempt attempt;
    attempt.protocol = protocol;
    attempt.host = "192.0.2.10";
    attempt.port = 443;
    attempt.username = "lab-user";
    attempt.credential_kind = crowbar::CredentialKind::Password;
    attempt.secret = "synthetic-lab-password";
    attempt.credential_ref = "passwords.txt:1";
    return attempt;
}

}  // namespace

int main() {
    try {
        auto attempt = password_attempt(crowbar::Protocol::Ssh);
        expect(crowbar::validate_attempt(attempt).empty(), "valid SSH password attempt");
        attempt.secret.clear();
        expect(crowbar::validate_attempt(attempt).empty(), "empty password is an explicit candidate");

        attempt.credential_kind = crowbar::CredentialKind::PrivateKey;
        expect(!crowbar::validate_attempt(attempt).empty(), "SSH key attempt requires a path");
        attempt.credential_file = "lab-key";
        expect(crowbar::validate_attempt(attempt).empty(), "valid SSH private-key attempt");

        attempt = password_attempt(crowbar::Protocol::Rdp);
        attempt.domain = "LAB";
        expect(crowbar::validate_attempt(attempt).empty(), "RDP accepts a domain");
        attempt.credential_kind = crowbar::CredentialKind::PrivateKey;
        expect(!crowbar::validate_attempt(attempt).empty(), "RDP rejects non-password credentials");

        attempt = password_attempt(crowbar::Protocol::OpenVpn);
        attempt.domain = "NOT-APPLICABLE";
        expect(!crowbar::validate_attempt(attempt).empty(), "OpenVPN rejects an RDP domain");

        std::vector<std::unique_ptr<crowbar::IAuthEngine>> engines;
        engines.push_back(crowbar::make_native_ssh_engine());
        engines.push_back(crowbar::make_native_rdp_engine());
        engines.push_back(crowbar::make_native_openvpn_engine());
        for (auto& engine : engines) {
            expect(engine->descriptor().state == crowbar::BackendState::Scaffold ||
                       (engine->descriptor().protocol != crowbar::Protocol::OpenVpn &&
                        engine->descriptor().state == crowbar::BackendState::Operational),
                   "only compiled native adapters may be operational");
            attempt = password_attempt(engine->descriptor().protocol);
            if (engine->descriptor().state == crowbar::BackendState::Scaffold) {
                const auto result = engine->authenticate(attempt, {});
                expect(result.outcome == crowbar::Outcome::BackendUnavailable,
                       "native scaffold cannot report a false authentication result");
                expect(!result.authenticated(), "native scaffold is not authenticated");
                expect(result.detail.find(attempt.secret) == std::string::npos,
                       "result detail never contains the candidate secret");
            }

            std::stop_source cancellation;
            cancellation.request_stop();
            expect(engine->authenticate(attempt, cancellation.get_token()).outcome ==
                       crowbar::Outcome::Cancelled,
                   "cancellation is honored before backend dispatch");
        }

        auto ssh = crowbar::make_native_ssh_engine();
        attempt = password_attempt(crowbar::Protocol::Rdp);
        expect(ssh->authenticate(attempt, {}).outcome == crowbar::Outcome::InvalidAttempt,
               "engine rejects an attempt for another protocol");
        attempt = password_attempt(crowbar::Protocol::Ssh);
        attempt.port = 0;
        expect(ssh->authenticate(attempt, {}).outcome == crowbar::Outcome::InvalidAttempt,
               "engine rejects an invalid port");

        const auto registry = crowbar::backend_registry();
        expect(registry.size() == 7, "registry contains three native and four process backends");
        std::size_t native_count = 0;
        for (const auto& descriptor : registry) {
            if (descriptor.kind == crowbar::BackendKind::Native) {
                ++native_count;
                expect(descriptor.state == crowbar::BackendState::Scaffold ||
                           (descriptor.protocol != crowbar::Protocol::OpenVpn &&
                            descriptor.state == crowbar::BackendState::Operational),
                       "registry only marks a compiled native adapter operational");
            }
        }
        expect(native_count == 3, "registry includes every requested native engine");
        expect(crowbar::to_string(crowbar::Outcome::AuthenticationRejected) ==
                   "authentication_rejected",
               "stable outcome names for structured output");

        std::cout << "All engine tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Test failure: " << error.what() << '\n';
        return 1;
    }
}
