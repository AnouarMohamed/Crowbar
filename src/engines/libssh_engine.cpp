#include "libssh_engine.hpp"

#include "native_engine.hpp"

#include <libssh/libssh.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <limits>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

namespace crowbar::detail {
namespace {

using Clock = std::chrono::steady_clock;

struct Interrupted {
    Outcome outcome;
};

void ensure_libssh_initialized() {
    static std::once_flag once;
    std::call_once(once, [] {
        if (ssh_init() != SSH_OK) {
            throw std::runtime_error("could not initialize libssh");
        }
    });
}

class Session {
public:
    Session() : handle_(ssh_new()), event_(ssh_event_new()) {
        if (handle_ == nullptr || event_ == nullptr) {
            throw std::runtime_error("could not allocate an SSH session");
        }
        ssh_set_blocking(handle_, 0);
    }

    ~Session() {
        if (registered_) ssh_event_remove_session(event_, handle_);
        if (event_ != nullptr) ssh_event_free(event_);
        if (handle_ != nullptr) {
            ssh_silent_disconnect(handle_);
            ssh_free(handle_);
        }
    }

    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;

    ssh_session get() const { return handle_; }
    ssh_event event() const { return event_; }

    void ensure_event_registered() {
        if (!registered_ && ssh_event_add_session(event_, handle_) != SSH_OK) {
            throw std::runtime_error("could not prepare the SSH event loop");
        }
        registered_ = true;
    }

private:
    ssh_session handle_ = nullptr;
    ssh_event event_ = nullptr;
    bool registered_ = false;
};

class Key {
public:
    ~Key() {
        if (handle_ != nullptr) ssh_key_free(handle_);
    }

    ssh_key* receive() { return &handle_; }
    ssh_key get() const { return handle_; }

private:
    ssh_key handle_ = nullptr;
};

struct AttemptContext {
    Session* owner;
    ssh_session session;
    Clock::time_point deadline;
    std::stop_token stop;
};

void check_interrupted(const AttemptContext& context) {
    if (context.stop.stop_requested()) throw Interrupted{Outcome::Cancelled};
    if (Clock::now() >= context.deadline) throw Interrupted{Outcome::TimedOut};
}

template <typename Pending, typename Call>
int drive(AttemptContext& context, Pending pending, Call call) {
    while (true) {
        check_interrupted(context);
        const int result = call();
        if (!pending(result)) return result;

        check_interrupted(context);
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            context.deadline - Clock::now());
        const auto wait_ms = std::clamp<std::int64_t>(remaining.count(), 1, 100);
        context.owner->ensure_event_registered();
        if (ssh_event_dopoll(context.owner->event(), static_cast<int>(wait_ms)) == SSH_ERROR) {
            return SSH_ERROR;
        }
    }
}

void set_option(ssh_session session, ssh_options_e option, const void* value,
                const char* description) {
    if (ssh_options_set(session, option, value) != SSH_OK) {
        throw std::runtime_error(std::string("could not configure SSH ") + description);
    }
}

int error_code(ssh_session session) {
    return ssh_get_error_code(session);
}

std::string lower(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char character) {
        return static_cast<char>(std::tolower(character));
    });
    return value;
}

BackendDescriptor libssh_descriptor() {
    return BackendDescriptor{
        "native-libssh",
        Protocol::Ssh,
        BackendKind::Native,
        BackendState::Operational,
        EngineCapabilities{
            .password = true,
            .private_key = true,
            .keyboard_interactive = true,
        },
        std::string("native libssh adapter (") + ssh_version(0) + ")",
    };
}

class LibSshEngine final : public NativeEngineBase {
public:
    explicit LibSshEngine(SshEngineOptions options)
        : NativeEngineBase(libssh_descriptor()), options_(std::move(options)) {
        ensure_libssh_initialized();
    }

protected:
    AttemptResult authenticate_native(const Attempt& attempt, std::stop_token stop) override {
        try {
            const auto deadline = Clock::now() + attempt.timeout;
            Session session;
            configure(session.get(), attempt);
            AttemptContext context{&session, session.get(), deadline, stop};

            const int connected = drive(
                context, [](int result) { return result == SSH_AGAIN; },
                [&] { return ssh_connect(session.get()); });
            if (connected != SSH_OK) {
                return make_result(Outcome::ConnectionFailed, "SSH connection failed",
                                   error_code(session.get()), true);
            }

            if (auto host_result = verify_host(session.get())) return *host_result;
            check_interrupted(context);

            switch (attempt.credential_kind) {
                case CredentialKind::Password:
                    return authenticate_password(context, attempt);
                case CredentialKind::PrivateKey:
                    return authenticate_key(context, attempt);
                case CredentialKind::KeyboardInteractive:
                    return authenticate_keyboard_interactive(context, attempt);
                default:
                    return make_result(Outcome::InvalidAttempt,
                                       "credential kind is not supported by the SSH engine");
            }
        } catch (const Interrupted& interrupted) {
            return make_result(interrupted.outcome,
                               interrupted.outcome == Outcome::Cancelled ? "attempt cancelled"
                                                                         : "attempt timed out",
                               std::nullopt, interrupted.outcome == Outcome::TimedOut);
        } catch (const std::exception& error) {
            return make_result(Outcome::BackendError, error.what());
        }
    }

private:
    void configure(ssh_session session, const Attempt& attempt) const {
        const unsigned int port = attempt.port;
        using TimeoutRepresentation = std::chrono::milliseconds::rep;
        const auto bounded_seconds = std::clamp<TimeoutRepresentation>(
            attempt.timeout.count() / 1000, TimeoutRepresentation{0},
            static_cast<TimeoutRepresentation>(std::numeric_limits<long>::max()));
        const long timeout_seconds = static_cast<long>(bounded_seconds);
        const long timeout_microseconds =
            static_cast<long>(attempt.timeout.count() % 1000) * 1000;
        const int strict_host_keys = 1;
        const int no_logging = SSH_LOG_NONE;
        const bool process_config = options_.process_user_config;
        const std::string known_hosts = options_.known_hosts.string();

        set_option(session, SSH_OPTIONS_HOST, attempt.host.c_str(), "target");
        set_option(session, SSH_OPTIONS_PORT, &port, "port");
        set_option(session, SSH_OPTIONS_USER, attempt.username.c_str(), "username");
        set_option(session, SSH_OPTIONS_TIMEOUT, &timeout_seconds, "timeout");
        set_option(session, SSH_OPTIONS_TIMEOUT_USEC, &timeout_microseconds, "timeout");
        set_option(session, SSH_OPTIONS_STRICTHOSTKEYCHECK, &strict_host_keys, "host-key policy");
        set_option(session, SSH_OPTIONS_LOG_VERBOSITY, &no_logging, "logging");
        set_option(session, SSH_OPTIONS_PROCESS_CONFIG, &process_config, "configuration policy");
        if (!known_hosts.empty()) {
            set_option(session, SSH_OPTIONS_KNOWNHOSTS, known_hosts.c_str(), "known-hosts path");
        }
    }

    std::optional<AttemptResult> verify_host(ssh_session session) const {
        auto known = ssh_session_is_known_server(session);
        if (known == SSH_KNOWN_HOSTS_OK) return std::nullopt;
        if (known == SSH_KNOWN_HOSTS_ERROR) {
            return make_result(Outcome::BackendError, "could not verify the SSH host key", known);
        }

        if (options_.host_key_policy == SshHostKeyPolicy::AcceptNew &&
            (known == SSH_KNOWN_HOSTS_UNKNOWN || known == SSH_KNOWN_HOSTS_NOT_FOUND)) {
            static std::mutex known_hosts_mutex;
            const std::lock_guard<std::mutex> lock(known_hosts_mutex);
            known = ssh_session_is_known_server(session);
            if (known == SSH_KNOWN_HOSTS_OK) return std::nullopt;
            if (known == SSH_KNOWN_HOSTS_UNKNOWN || known == SSH_KNOWN_HOSTS_NOT_FOUND) {
                const int updated = ssh_session_update_known_hosts(session);
                if (updated != SSH_OK) {
                    return make_result(Outcome::BackendError,
                                       "could not record a new SSH host key", updated);
                }
                return std::nullopt;
            }
        }

        return make_result(Outcome::HostKeyRejected,
                           "SSH host key is unknown, changed, or untrusted", known);
    }

    AttemptResult map_auth_result(ssh_session session, int result) const {
        switch (result) {
            case SSH_AUTH_SUCCESS:
                return make_result(Outcome::Authenticated, "SSH authentication succeeded");
            case SSH_AUTH_DENIED:
                return make_result(Outcome::AuthenticationRejected,
                                   "SSH authentication was rejected", result);
            case SSH_AUTH_PARTIAL:
                return make_result(Outcome::AdditionalAuthenticationRequired,
                                   "SSH credential step was accepted; another factor is required",
                                   result);
            case SSH_AUTH_INFO:
                return make_result(Outcome::AdditionalAuthenticationRequired,
                                   "SSH authentication requires additional interaction", result);
            case SSH_AUTH_ERROR:
                if (!ssh_is_connected(session)) {
                    return make_result(Outcome::ConnectionFailed,
                                       "SSH connection ended during authentication",
                                       error_code(session), true);
                }
                return make_result(Outcome::ProtocolError, "SSH authentication protocol error",
                                   error_code(session));
            default:
                return make_result(Outcome::Inconclusive, "unrecognized SSH authentication result",
                                   result);
        }
    }

    AttemptResult authenticate_password(AttemptContext& context, const Attempt& attempt) {
        const int result = drive(
            context, [](int code) { return code == SSH_AUTH_AGAIN; },
            [&] {
                return ssh_userauth_password(context.session, nullptr, attempt.secret.c_str());
            });
        return map_auth_result(context.session, result);
    }

    AttemptResult authenticate_key(AttemptContext& context, const Attempt& attempt) {
        Key key;
        const std::string path = attempt.credential_file.string();
        const char* passphrase = attempt.secret.empty() ? nullptr : attempt.secret.c_str();
        const int imported = ssh_pki_import_privkey_file(
            path.c_str(), passphrase, nullptr, nullptr, key.receive());
        if (imported != SSH_OK) {
            return make_result(Outcome::InvalidAttempt,
                               "could not import the selected SSH private key or passphrase",
                               imported);
        }
        check_interrupted(context);
        const int result = drive(
            context, [](int code) { return code == SSH_AUTH_AGAIN; },
            [&] { return ssh_userauth_publickey(context.session, nullptr, key.get()); });
        return map_auth_result(context.session, result);
    }

    AttemptResult authenticate_keyboard_interactive(AttemptContext& context,
                                                     const Attempt& attempt) {
        int result = drive(
            context, [](int code) { return code == SSH_AUTH_AGAIN; },
            [&] { return ssh_userauth_kbdint(context.session, nullptr, nullptr); });

        constexpr int max_rounds = 8;
        constexpr int max_prompts = 16;
        for (int round = 0; result == SSH_AUTH_INFO && round < max_rounds; ++round) {
            check_interrupted(context);
            const int prompts = ssh_userauth_kbdint_getnprompts(context.session);
            if (prompts < 0 || prompts > max_prompts) {
                return make_result(Outcome::AdditionalAuthenticationRequired,
                                   "SSH keyboard-interactive challenge exceeds supported limits",
                                   prompts);
            }
            for (int index = 0; index < prompts; ++index) {
                char echo = 0;
                const char* raw_prompt = ssh_userauth_kbdint_getprompt(
                    context.session, static_cast<unsigned int>(index), &echo);
                if (raw_prompt == nullptr) {
                    return make_result(Outcome::ProtocolError,
                                       "SSH keyboard-interactive prompt is missing");
                }
                if (echo != 0 || lower(raw_prompt).find("password") == std::string::npos) {
                    return make_result(Outcome::AdditionalAuthenticationRequired,
                                       "SSH challenge is not a recognized password prompt");
                }
                if (ssh_userauth_kbdint_setanswer(
                        context.session, static_cast<unsigned int>(index),
                        attempt.secret.c_str()) != SSH_OK) {
                    return make_result(Outcome::BackendError,
                                       "could not answer the SSH keyboard-interactive challenge");
                }
            }
            result = drive(
                context, [](int code) { return code == SSH_AUTH_AGAIN; },
                [&] { return ssh_userauth_kbdint(context.session, nullptr, nullptr); });
        }
        if (result == SSH_AUTH_INFO) {
            return make_result(Outcome::AdditionalAuthenticationRequired,
                               "SSH keyboard-interactive challenge exceeded the round limit");
        }
        return map_auth_result(context.session, result);
    }

    SshEngineOptions options_;
};

}  // namespace

std::unique_ptr<IAuthEngine> make_libssh_engine(SshEngineOptions options) {
    return std::make_unique<LibSshEngine>(std::move(options));
}

}  // namespace crowbar::detail
