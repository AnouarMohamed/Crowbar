#include "freerdp_engine.hpp"

#include <freerdp/error.h>

#include <chrono>
#include <iostream>
#include <stdexcept>
#include <string>

#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace {

void expect(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

#ifndef _WIN32
class Socket {
public:
    Socket() : fd_(::socket(AF_INET, SOCK_STREAM, 0)) {
        if (fd_ < 0) throw std::runtime_error("could not allocate loopback test socket");
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = 0;
        if (bind(fd_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
            close(fd_);
            throw std::runtime_error("could not bind loopback test socket");
        }
        socklen_t size = sizeof(address);
        if (getsockname(fd_, reinterpret_cast<sockaddr*>(&address), &size) != 0) {
            close(fd_);
            throw std::runtime_error("could not inspect loopback test socket");
        }
        port_ = ntohs(address.sin_port);
    }

    ~Socket() { close(fd_); }

    std::uint16_t port() const { return port_; }

private:
    int fd_ = -1;
    std::uint16_t port_ = 0;
};
#endif

}  // namespace

int main() {
    try {
        expect(crowbar::detail::classify_rdp_error(FREERDP_ERROR_SUCCESS).outcome ==
                   crowbar::Outcome::Authenticated,
               "FreeRDP success classification");
        expect(crowbar::detail::classify_rdp_error(FREERDP_ERROR_AUTHENTICATION_FAILED).outcome ==
                   crowbar::Outcome::AuthenticationRejected,
               "FreeRDP rejected-credential classification");
        expect(crowbar::detail::classify_rdp_error(FREERDP_ERROR_CONNECT_ACCOUNT_LOCKED_OUT).outcome ==
                   crowbar::Outcome::AccountLocked,
               "FreeRDP account-lock classification");
        expect(crowbar::detail::classify_rdp_error(FREERDP_ERROR_CONNECT_PASSWORD_EXPIRED).outcome ==
                   crowbar::Outcome::PasswordExpired,
               "FreeRDP password-expiry classification");
        expect(crowbar::detail::classify_rdp_error(FREERDP_ERROR_INSUFFICIENT_PRIVILEGES).outcome ==
                   crowbar::Outcome::AccessDenied,
               "insufficient privileges are not authentication success");
        expect(crowbar::detail::classify_rdp_error(FREERDP_ERROR_CONNECT_ACTIVATION_TIMEOUT).outcome ==
                   crowbar::Outcome::TimedOut,
               "FreeRDP timeout classification");
        expect(crowbar::detail::classify_rdp_error(0xdeadbeefU).outcome ==
                   crowbar::Outcome::Inconclusive,
               "unknown FreeRDP errors remain inconclusive");

        crowbar::RdpEngineOptions options;
        options.certificate_policy = crowbar::RdpCertificatePolicy::PinnedSha256;
        options.pinned_sha256 = "not-a-sha256-fingerprint";
        bool rejected_pin = false;
        try {
            auto invalid = crowbar::make_native_rdp_engine(options);
            (void)invalid;
        } catch (const std::invalid_argument&) {
            rejected_pin = true;
        }
        expect(rejected_pin, "invalid RDP certificate pin is rejected before network activity");

        options.pinned_sha256 =
            "00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:"
            "00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff";
        auto valid = crowbar::make_native_rdp_engine(options);
        expect(valid->descriptor().state == crowbar::BackendState::Operational,
               "valid RDP certificate pin is accepted");

#ifndef _WIN32
        Socket refused_socket;
        crowbar::Attempt refused;
        refused.protocol = crowbar::Protocol::Rdp;
        refused.host = "127.0.0.1";
        refused.port = refused_socket.port();
        refused.username = "synthetic-user";
        refused.secret = "synthetic-password";
        refused.timeout = std::chrono::seconds(2);
        const auto refused_result = valid->authenticate(refused, {});
        if (refused_result.outcome != crowbar::Outcome::ConnectionFailed) {
            std::cerr << "unexpected loopback RDP result: "
                      << crowbar::to_string(refused_result.outcome) << ": "
                      << refused_result.detail << '\n';
        }
        expect(refused_result.outcome == crowbar::Outcome::ConnectionFailed,
               "loopback connection refusal is a transport error, not an auth result");
        expect(!refused_result.authenticated(), "connection refusal never reports authentication");
#endif

        std::cout << "All native RDP tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Test failure: " << error.what() << '\n';
        return 1;
    }
}
