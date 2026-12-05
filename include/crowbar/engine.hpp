#pragma once

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

namespace crowbar {

enum class Protocol { Ssh, Rdp, OpenVpn, Vnc };

enum class CredentialKind { Password, PrivateKey, KeyboardInteractive, PasswordFile };

// secret is never copied into an AttemptResult or written to a log. For a
// PrivateKey attempt it contains the optional key passphrase, not key material.
struct Attempt {
    Protocol protocol = Protocol::Ssh;
    std::string host;
    std::uint16_t port = 0;
    std::string username;
    std::string domain;
    CredentialKind credential_kind = CredentialKind::Password;
    std::string secret;
    std::filesystem::path credential_file;
    std::string credential_ref;
    std::chrono::milliseconds timeout{15000};
};

enum class Outcome {
    Authenticated,
    AuthenticationRejected,
    AdditionalAuthenticationRequired,
    AccessDenied,
    AccountLocked,
    PasswordExpired,
    HostKeyRejected,
    CertificateRejected,
    ConnectionFailed,
    TimedOut,
    Cancelled,
    InvalidAttempt,
    ProtocolError,
    BackendError,
    BackendUnavailable,
    Inconclusive,
};

struct AttemptResult {
    Outcome outcome = Outcome::Inconclusive;
    std::string backend_id;
    std::string detail;
    std::optional<std::int64_t> native_code;
    bool retryable = false;

    // Partial authentication and post-authentication access failures are not
    // credential successes. Only a completed authentication exchange qualifies.
    bool authenticated() const noexcept { return outcome == Outcome::Authenticated; }
};

enum class BackendKind { Native, Process };
enum class BackendState { Operational, Scaffold, Unavailable };

struct EngineCapabilities {
    bool password = false;
    bool private_key = false;
    bool keyboard_interactive = false;
    bool domain = false;
    bool password_file = false;
    bool authentication_without_tunnel = false;
};

struct BackendDescriptor {
    std::string id;
    Protocol protocol = Protocol::Ssh;
    BackendKind kind = BackendKind::Native;
    BackendState state = BackendState::Unavailable;
    EngineCapabilities capabilities;
    std::string detail;
};

class IAuthEngine {
public:
    virtual ~IAuthEngine() = default;

    virtual const BackendDescriptor& descriptor() const noexcept = 0;
    virtual AttemptResult authenticate(const Attempt& attempt, std::stop_token stop) = 0;
};

// Validation is deliberately independent of network clients so every backend
// applies the same input contract and can be tested without a live service.
std::vector<std::string> validate_attempt(const Attempt& attempt);

std::string_view to_string(Protocol protocol) noexcept;
std::string_view to_string(Outcome outcome) noexcept;
std::string_view to_string(BackendKind kind) noexcept;
std::string_view to_string(BackendState state) noexcept;

}  // namespace crowbar
