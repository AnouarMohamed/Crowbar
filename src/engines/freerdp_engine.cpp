#include "freerdp_engine.hpp"

#include "native_engine.hpp"

#include <freerdp/error.h>
#include <freerdp/freerdp.h>
#include <freerdp/settings.h>
#include <winpr/wlog.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cctype>
#include <limits>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>

namespace crowbar::detail {
namespace {

using Clock = std::chrono::steady_clock;

void configure_library_logging() {
    static std::once_flag once;
    std::call_once(once, [] {
        if (!WLog_SetLogLevel(WLog_GetRoot(), WLOG_OFF)) {
            throw std::runtime_error("could not disable FreeRDP console logging");
        }
    });
}

struct CrowbarRdpContext {
    rdpContext base;
    BOOL certificate_rejected = FALSE;
};

class Instance {
public:
    Instance() : handle_(freerdp_new()) {
        if (handle_ == nullptr) throw std::runtime_error("could not allocate a FreeRDP instance");
        handle_->ContextSize = sizeof(CrowbarRdpContext);
        if (!freerdp_context_new(handle_)) {
            throw std::runtime_error("could not allocate a FreeRDP context");
        }
        context_created_ = true;
    }

    ~Instance() {
        if (context_created_) freerdp_context_free(handle_);
        if (handle_ != nullptr) freerdp_free(handle_);
    }

    Instance(const Instance&) = delete;
    Instance& operator=(const Instance&) = delete;

    freerdp* get() const { return handle_; }
    rdpSettings* settings() const { return handle_->context->settings; }
    CrowbarRdpContext* context() const {
        return reinterpret_cast<CrowbarRdpContext*>(handle_->context);
    }

private:
    freerdp* handle_ = nullptr;
    bool context_created_ = false;
};

void require(BOOL result, const char* message) {
    if (!result) throw std::runtime_error(message);
}

void set_bool(rdpSettings* settings, FreeRDP_Settings_Keys_Bool key, BOOL value,
              const char* message) {
    require(freerdp_settings_set_bool(settings, key, value), message);
}

void set_uint32(rdpSettings* settings, FreeRDP_Settings_Keys_UInt32 key, UINT32 value,
                const char* message) {
    require(freerdp_settings_set_uint32(settings, key, value), message);
}

void set_string(rdpSettings* settings, FreeRDP_Settings_Keys_String key, const char* value,
                const char* message) {
    require(freerdp_settings_set_string(settings, key, value), message);
}

std::string normalize_sha256(const std::string& input) {
    std::string normalized;
    normalized.reserve(64);
    for (const unsigned char character : input) {
        if (character == ':') continue;
        if (!std::isxdigit(character)) {
            throw std::invalid_argument("RDP pinned_sha256 must contain exactly 32 bytes of hex");
        }
        normalized.push_back(static_cast<char>(std::tolower(character)));
    }
    if (normalized.size() != 64) {
        throw std::invalid_argument("RDP pinned_sha256 must contain exactly 32 bytes of hex");
    }
    return "sha256:" + normalized;
}

DWORD reject_certificate(freerdp* instance, const char*, UINT16, const char*, const char*,
                         const char*, const char*, DWORD) {
    auto* context = reinterpret_cast<CrowbarRdpContext*>(instance->context);
    context->certificate_rejected = TRUE;
    return 0;
}

DWORD reject_changed_certificate(freerdp* instance, const char*, UINT16, const char*, const char*,
                                 const char*, const char*, const char*, const char*, const char*,
                                 DWORD) {
    auto* context = reinterpret_cast<CrowbarRdpContext*>(instance->context);
    context->certificate_rejected = TRUE;
    return 0;
}

BackendDescriptor freerdp_descriptor() {
    return BackendDescriptor{
        "native-freerdp",
        Protocol::Rdp,
        BackendKind::Native,
        BackendState::Operational,
        EngineCapabilities{
            .password = true,
            .domain = true,
        },
        "native FreeRDP NLA adapter",
    };
}

class FreeRdpEngine final : public NativeEngineBase {
public:
    explicit FreeRdpEngine(RdpEngineOptions options)
        : NativeEngineBase(freerdp_descriptor()), options_(std::move(options)) {
        if (options_.certificate_policy == RdpCertificatePolicy::PinnedSha256) {
            pinned_sha256_ = normalize_sha256(options_.pinned_sha256);
        }
        configure_library_logging();
    }

protected:
    AttemptResult authenticate_native(const Attempt& attempt, std::stop_token stop) override {
        try {
            Instance instance;
            configure(instance, attempt);

            static std::mutex tofu_mutex;
            std::unique_lock<std::mutex> tofu_lock(tofu_mutex, std::defer_lock);
            if (options_.certificate_policy == RdpCertificatePolicy::TrustOnFirstUse) {
                tofu_lock.lock();
            }

            std::atomic<bool> finished = false;
            std::atomic<bool> cancelled = false;
            std::atomic<bool> timed_out = false;
            std::mutex completion_mutex;
            std::condition_variable completion;
            UINT32 native_error = FREERDP_ERROR_SUCCESS;
            const auto deadline = Clock::now() + attempt.timeout;

            {
                std::stop_callback on_stop(stop, [&] {
                    if (!finished.load()) {
                        cancelled.store(true);
                        freerdp_abort_connect_context(instance.get()->context);
                    }
                });

                std::jthread connector([&] {
                    (void)freerdp_connect(instance.get());
                    native_error = freerdp_get_last_error(instance.get()->context);
                    freerdp_abort_connect_context(instance.get()->context);
                    freerdp_disconnect(instance.get());
                    finished.store(true);
                    completion.notify_one();
                });

                {
                    std::unique_lock<std::mutex> lock(completion_mutex);
                    if (!completion.wait_until(lock, deadline, [&] { return finished.load(); })) {
                        timed_out.store(true);
                        freerdp_abort_connect_context(instance.get()->context);
                    }
                }
                connector.join();
            }

            if (timed_out.load()) {
                return make_result(Outcome::TimedOut, "RDP attempt timed out", native_error, true);
            }
            if (cancelled.load() || stop.stop_requested()) {
                return make_result(Outcome::Cancelled, "RDP attempt cancelled", native_error);
            }
            if (instance.context()->certificate_rejected) {
                return make_result(Outcome::CertificateRejected,
                                   "RDP certificate policy rejected the server certificate",
                                   native_error);
            }

            const auto classification = classify_rdp_error(native_error);
            const char* raw_name = freerdp_get_last_error_name(native_error);
            const std::string detail = raw_name == nullptr ? "FreeRDP authentication completed"
                                                           : raw_name;
            return make_result(classification.outcome, detail,
                               static_cast<std::int64_t>(native_error), classification.retryable);
        } catch (const std::exception& error) {
            return make_result(Outcome::BackendError, error.what());
        }
    }

private:
    void configure(Instance& instance, const Attempt& attempt) const {
        auto* settings = instance.settings();
        const auto timeout_ms = std::clamp<std::uint64_t>(
            static_cast<std::uint64_t>(attempt.timeout.count()), 1,
            std::numeric_limits<UINT32>::max());

        set_string(settings, FreeRDP_ServerHostname, attempt.host.c_str(),
                   "could not set the RDP target");
        set_uint32(settings, FreeRDP_ServerPort, attempt.port, "could not set the RDP port");
        set_string(settings, FreeRDP_Username, attempt.username.c_str(),
                   "could not set the RDP username");
        set_string(settings, FreeRDP_Password, attempt.secret.c_str(),
                   "could not set the RDP password");
        set_string(settings, FreeRDP_Domain, attempt.domain.c_str(), "could not set the RDP domain");
        set_uint32(settings, FreeRDP_TcpConnectTimeout, static_cast<UINT32>(timeout_ms),
                   "could not set the RDP connection timeout");

        set_bool(settings, FreeRDP_NlaSecurity, TRUE, "could not require RDP NLA");
        set_bool(settings, FreeRDP_TlsSecurity, FALSE, "could not disable TLS-only RDP");
        set_bool(settings, FreeRDP_RdpSecurity, FALSE, "could not disable legacy RDP security");
        set_bool(settings, FreeRDP_ExtSecurity, FALSE, "could not disable extended RDP security");
        set_bool(settings, FreeRDP_AadSecurity, FALSE, "could not disable RDP AAD security");
        set_bool(settings, FreeRDP_RdstlsSecurity, FALSE, "could not disable RDSTLS");
        set_bool(settings, FreeRDP_UseRdpSecurityLayer, FALSE,
                   "could not disable the legacy RDP security layer");
        set_bool(settings, FreeRDP_NegotiateSecurityLayer, TRUE,
                   "could not configure RDP security negotiation");
        set_bool(settings, FreeRDP_AuthenticationOnly, TRUE, "could not enable RDP auth-only mode");
        set_bool(settings, FreeRDP_PromptForCredentials, FALSE, "could not disable RDP prompts");
        set_bool(settings, FreeRDP_SmartcardLogon, FALSE, "could not disable RDP smart-card logon");
        set_bool(settings, FreeRDP_GatewayEnabled, FALSE, "could not disable the RDP gateway");
        set_bool(settings, FreeRDP_AutoReconnectionEnabled, FALSE,
                   "could not disable RDP automatic reconnect");

        set_uint32(settings, FreeRDP_AuthenticationLevel, 2,
                   "could not set RDP certificate authentication level");
        set_bool(settings, FreeRDP_IgnoreCertificate,
                 options_.certificate_policy == RdpCertificatePolicy::InsecureIgnore,
                 "could not configure RDP certificate verification");
        set_bool(settings, FreeRDP_AutoAcceptCertificate,
                 options_.certificate_policy == RdpCertificatePolicy::TrustOnFirstUse,
                 "could not configure RDP certificate enrollment");
        set_bool(settings, FreeRDP_AutoDenyCertificate,
                 options_.certificate_policy == RdpCertificatePolicy::Strict ||
                     options_.certificate_policy == RdpCertificatePolicy::PinnedSha256,
                 "could not configure RDP certificate refusal");
        set_string(settings, FreeRDP_CertificateAcceptedFingerprints,
                   pinned_sha256_.empty() ? nullptr : pinned_sha256_.c_str(),
                   "could not configure the RDP certificate pin");

        if (!options_.config_path.empty()) {
            if (options_.certificate_policy == RdpCertificatePolicy::TrustOnFirstUse) {
                std::filesystem::create_directories(options_.config_path);
            }
            const std::string config_path = options_.config_path.string();
            set_string(settings, FreeRDP_ConfigPath, config_path.c_str(),
                       "could not set the FreeRDP configuration path");
        }

        instance.get()->AuthenticateEx = [](freerdp*, char**, char**, char**,
                                            rdp_auth_reason) -> BOOL { return FALSE; };
        instance.get()->RetryDialog = [](freerdp*, const char*, size_t, void*) -> SSIZE_T {
            return -1;
        };

        switch (options_.certificate_policy) {
            case RdpCertificatePolicy::Strict:
            case RdpCertificatePolicy::PinnedSha256:
                instance.get()->VerifyCertificateEx = reject_certificate;
                instance.get()->VerifyChangedCertificateEx = reject_changed_certificate;
                break;
            case RdpCertificatePolicy::TrustOnFirstUse:
                instance.get()->VerifyCertificateEx = nullptr;
                instance.get()->VerifyChangedCertificateEx = reject_changed_certificate;
                break;
            case RdpCertificatePolicy::InsecureIgnore:
                instance.get()->VerifyCertificateEx = nullptr;
                instance.get()->VerifyChangedCertificateEx = nullptr;
                break;
        }
    }

    RdpEngineOptions options_;
    std::string pinned_sha256_;
};

}  // namespace

RdpErrorClassification classify_rdp_error(const std::uint32_t error) noexcept {
    switch (error) {
        case FREERDP_ERROR_SUCCESS:
            return {Outcome::Authenticated, false};
        case FREERDP_ERROR_AUTHENTICATION_FAILED:
        case FREERDP_ERROR_CONNECT_WRONG_PASSWORD:
        case FREERDP_ERROR_CONNECT_LOGON_FAILURE:
            return {Outcome::AuthenticationRejected, false};
        case FREERDP_ERROR_CONNECT_ACCOUNT_LOCKED_OUT:
            return {Outcome::AccountLocked, false};
        case FREERDP_ERROR_CONNECT_PASSWORD_EXPIRED:
        case FREERDP_ERROR_CONNECT_PASSWORD_CERTAINLY_EXPIRED:
        case FREERDP_ERROR_CONNECT_PASSWORD_MUST_CHANGE:
            return {Outcome::PasswordExpired, false};
        case FREERDP_ERROR_CONNECT_ACCOUNT_DISABLED:
        case FREERDP_ERROR_CONNECT_ACCOUNT_EXPIRED:
        case FREERDP_ERROR_CONNECT_ACCOUNT_RESTRICTION:
        case FREERDP_ERROR_CONNECT_LOGON_TYPE_NOT_GRANTED:
        case FREERDP_ERROR_CONNECT_ACCESS_DENIED:
        case FREERDP_ERROR_CONNECT_CLIENT_REVOKED:
        case FREERDP_ERROR_INSUFFICIENT_PRIVILEGES:
            return {Outcome::AccessDenied, false};
        case FREERDP_ERROR_CONNECT_NO_OR_MISSING_CREDENTIALS:
            return {Outcome::InvalidAttempt, false};
        case FREERDP_ERROR_CONNECT_CANCELLED:
            return {Outcome::Cancelled, false};
        case FREERDP_ERROR_CONNECT_ACTIVATION_TIMEOUT:
            return {Outcome::TimedOut, true};
        case FREERDP_ERROR_DNS_ERROR:
        case FREERDP_ERROR_DNS_NAME_NOT_FOUND:
        case FREERDP_ERROR_CONNECT_FAILED:
        case FREERDP_ERROR_CONNECT_TRANSPORT_FAILED:
        case FREERDP_ERROR_TLS_CONNECT_FAILED:
        case FREERDP_ERROR_CONNECT_KDC_UNREACHABLE:
            return {Outcome::ConnectionFailed, true};
        case FREERDP_ERROR_SECURITY_NEGO_CONNECT_FAILED:
            return {Outcome::ProtocolError, false};
        default:
            return {Outcome::Inconclusive, false};
    }
}

std::unique_ptr<IAuthEngine> make_freerdp_engine(RdpEngineOptions options) {
    return std::make_unique<FreeRdpEngine>(std::move(options));
}

}  // namespace crowbar::detail
