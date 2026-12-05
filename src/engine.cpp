#include "crowbar/engine.hpp"

namespace crowbar {

std::vector<std::string> validate_attempt(const Attempt& attempt) {
    std::vector<std::string> errors;
    if (attempt.host.empty()) errors.emplace_back("target host is required");
    if (attempt.port == 0) errors.emplace_back("target port must be between 1 and 65535");
    if (attempt.timeout.count() <= 0) errors.emplace_back("attempt timeout must be positive");

    switch (attempt.protocol) {
        case Protocol::Ssh:
            if (attempt.username.empty()) errors.emplace_back("SSH username is required");
            if (attempt.credential_kind == CredentialKind::PrivateKey) {
                if (attempt.credential_file.empty()) {
                    errors.emplace_back("SSH private-key path is required");
                }
            } else if (attempt.credential_kind != CredentialKind::Password &&
                       attempt.credential_kind != CredentialKind::KeyboardInteractive) {
                errors.emplace_back("SSH requires a password, private key, or keyboard-interactive credential");
            }
            break;
        case Protocol::Rdp:
            if (attempt.username.empty()) errors.emplace_back("RDP username is required");
            if (attempt.credential_kind != CredentialKind::Password) {
                errors.emplace_back("RDP requires a password credential");
            }
            break;
        case Protocol::OpenVpn:
            if (attempt.username.empty()) errors.emplace_back("OpenVPN username is required");
            if (attempt.credential_kind != CredentialKind::Password) {
                errors.emplace_back("OpenVPN requires a password credential");
            }
            break;
        case Protocol::Vnc:
            if (attempt.credential_kind != CredentialKind::PasswordFile ||
                attempt.credential_file.empty()) {
                errors.emplace_back("VNC requires one password file");
            }
            break;
        default:
            errors.emplace_back("unsupported protocol");
            break;
    }

    if (attempt.protocol != Protocol::Rdp && !attempt.domain.empty()) {
        errors.emplace_back("domain is only valid for RDP attempts");
    }
    return errors;
}

std::string_view to_string(const Protocol protocol) noexcept {
    switch (protocol) {
        case Protocol::Ssh: return "ssh";
        case Protocol::Rdp: return "rdp";
        case Protocol::OpenVpn: return "openvpn";
        case Protocol::Vnc: return "vnc";
    }
    return "unknown";
}

std::string_view to_string(const Outcome outcome) noexcept {
    switch (outcome) {
        case Outcome::Authenticated: return "authenticated";
        case Outcome::AuthenticationRejected: return "authentication_rejected";
        case Outcome::AdditionalAuthenticationRequired: return "additional_authentication_required";
        case Outcome::AccessDenied: return "access_denied";
        case Outcome::AccountLocked: return "account_locked";
        case Outcome::PasswordExpired: return "password_expired";
        case Outcome::HostKeyRejected: return "host_key_rejected";
        case Outcome::CertificateRejected: return "certificate_rejected";
        case Outcome::ConnectionFailed: return "connection_failed";
        case Outcome::TimedOut: return "timed_out";
        case Outcome::Cancelled: return "cancelled";
        case Outcome::InvalidAttempt: return "invalid_attempt";
        case Outcome::ProtocolError: return "protocol_error";
        case Outcome::BackendError: return "backend_error";
        case Outcome::BackendUnavailable: return "backend_unavailable";
        case Outcome::Inconclusive: return "inconclusive";
    }
    return "unknown";
}

std::string_view to_string(const BackendKind kind) noexcept {
    switch (kind) {
        case BackendKind::Native: return "native";
        case BackendKind::Process: return "process";
    }
    return "unknown";
}

std::string_view to_string(const BackendState state) noexcept {
    switch (state) {
        case BackendState::Operational: return "operational";
        case BackendState::Scaffold: return "scaffold";
        case BackendState::Unavailable: return "unavailable";
    }
    return "unknown";
}

}  // namespace crowbar
