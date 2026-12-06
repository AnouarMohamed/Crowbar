#include "crowbar/core.hpp"
#include "crowbar/native_engines.hpp"

#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <spawn.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <limits>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;
extern char** environ;

namespace {

constexpr std::size_t kMaxAttempts = 200000;
constexpr std::size_t kMaxCapturedOutput = 1024 * 1024;

volatile sig_atomic_t g_cancellation_signal = 0;
struct OperationCancelled {};

void handle_cancellation_signal(int signal_number) {
    g_cancellation_signal = signal_number;
}

bool cancellation_requested() {
    return g_cancellation_signal != 0;
}

int cancellation_exit_status() {
    return 128 + (g_cancellation_signal == 0 ? SIGINT : g_cancellation_signal);
}

void install_signal_handlers() {
    struct sigaction action {};
    action.sa_handler = handle_cancellation_signal;
    sigemptyset(&action.sa_mask);
    action.sa_flags = 0;
    if (sigaction(SIGINT, &action, nullptr) != 0 ||
        sigaction(SIGTERM, &action, nullptr) != 0) {
        throw std::runtime_error("could not install cancellation signal handlers");
    }
}

enum class Mode { OpenVpn, Rdp, Ssh, SshKey, VncKey };
enum class Backend { Process, Native };

struct Options {
    Mode mode{};
    bool mode_set = false;
    Backend backend = Backend::Process;
    bool backend_set = false;
    std::vector<std::string> target_expressions;
    std::optional<fs::path> target_file;
    std::optional<std::string> username;
    std::optional<fs::path> username_file;
    std::string domain;
    std::optional<std::string> password;
    std::optional<fs::path> password_file;
    std::optional<fs::path> key_file;
    std::optional<fs::path> vpn_config;
    std::optional<unsigned> port;
    unsigned threads = 5;
    unsigned timeout_seconds = 15;
    bool discover = false;
    bool quiet = false;
    bool verbose = false;
    bool strict_host_keys = false;
    std::optional<fs::path> known_hosts;
    bool ignore_rdp_cert = false;
    std::string log_path = "crowbar.log";
    std::string output_path = "crowbar.out";
    std::string nmap = "nmap";
    std::string ssh = "ssh";
    std::string rdp = "xfreerdp";
    std::string openvpn = "openvpn";
    std::string vnc = "vncviewer";
};

struct Job {
    Mode mode;
    std::string target;
    std::string username;
    std::string password;
    fs::path key_file;
    fs::path vpn_config;
    std::string credential_ref;
};

struct ProcessResult {
    int exit_code = -1;
    bool timed_out = false;
    std::string output;
};

struct RunSummary {
    std::size_t attempted = 0;
    std::size_t successes = 0;
    std::size_t errors = 0;
    std::size_t cancelled = 0;
};

void terminate_process_group(pid_t child, int& status);

std::string trim(const std::string& value) {
    const auto first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    return value.substr(first, value.find_last_not_of(" \t\r\n") - first + 1);
}

std::string lower(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return value;
}

bool contains(const std::string& text, const std::string& needle) {
    return lower(text).find(lower(needle)) != std::string::npos;
}

std::string timestamp() {
    const auto now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    std::tm local{};
    localtime_r(&now, &local);
    std::ostringstream output;
    output << std::put_time(&local, "%Y-%m-%d %H:%M:%S");
    return output.str();
}

int open_output_file(const std::string& path) {
    int fd;
    do {
        fd = open(path.c_str(),
                  O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK,
                  S_IRUSR | S_IWUSR);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        throw std::runtime_error("cannot securely open output file " + path + ": " +
                                 std::strerror(errno));
    }

    struct stat metadata {};
    if (fstat(fd, &metadata) != 0 || !S_ISREG(metadata.st_mode)) {
        close(fd);
        throw std::runtime_error("output path is not a regular file: " + path);
    }
    if (fchmod(fd, S_IRUSR | S_IWUSR) != 0) {
        close(fd);
        throw std::runtime_error("cannot restrict output file permissions: " + path);
    }
    const int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) != 0) {
        close(fd);
        throw std::runtime_error("cannot configure output file: " + path);
    }
    return fd;
}

void write_all(int fd, const std::string& contents) {
    std::size_t written = 0;
    while (written < contents.size()) {
        const ssize_t count = ::write(fd, contents.data() + written, contents.size() - written);
        if (count > 0) {
            written += static_cast<std::size_t>(count);
        } else if (count < 0 && errno == EINTR) {
            continue;
        } else {
            throw std::runtime_error("could not write Crowbar output file");
        }
    }
}

class Logger {
public:
    Logger(const std::string& log_path, const std::string& output_path)
        : log_fd_(open_output_file(log_path)) {
        try {
            output_fd_ = open_output_file(output_path);
            struct stat log_metadata {};
            struct stat output_metadata {};
            if (fstat(log_fd_, &log_metadata) != 0 ||
                fstat(output_fd_, &output_metadata) != 0) {
                throw std::runtime_error("cannot inspect Crowbar output files");
            }
            if (log_metadata.st_dev == output_metadata.st_dev &&
                log_metadata.st_ino == output_metadata.st_ino) {
                throw std::invalid_argument("log and output paths must identify different files");
            }
        } catch (...) {
            if (output_fd_ >= 0) close(output_fd_);
            close(log_fd_);
            throw;
        }
    }

    ~Logger() {
        close(output_fd_);
        close(log_fd_);
    }

    Logger(const Logger&) = delete;
    Logger& operator=(const Logger&) = delete;

    void attempt(const std::string& message) { write(log_fd_, message, false); }
    void result(const std::string& message) { write(output_fd_, message, true); }
    void status(const std::string& message, bool to_console = true) {
        write(output_fd_, message, to_console);
    }

private:
    void write(int fd, const std::string& message, bool to_console) {
        std::lock_guard<std::mutex> lock(mutex_);
        const std::string line = timestamp() + " " + message + "\n";
        write_all(fd, line);
        if (to_console) std::cout << line << std::flush;
    }

    int log_fd_ = -1;
    int output_fd_ = -1;
    std::mutex mutex_;
};

void print_help(std::ostream& out) {
    out << R"(Crowbar - standalone offensive-security credential attack platform

Usage:
  crowbar -b MODE (-s TARGET[,TARGET...] | -S TARGET_FILE) [options]

Modes:
  openvpn   Test username/password authentication with OpenVPN
  rdp       Test username/password authentication with FreeRDP
  ssh       Test SSH username/password authentication with libssh
  sshkey    Test SSH private-key authentication with OpenSSH or libssh
  vnckey    Test one VNC password file with a VNC viewer

Targets and credentials:
  -s, --server EXPR          IPv4, CIDR, inclusive range, wildcard, or list
  -S, --serverfile FILE      File of target expressions, one per line
  -u, --username NAME        One username
  -U, --usernamefile FILE    Usernames, one per line
  -c, --passwd PASSWORD      One password
  -C, --passwdfile FILE      Passwords, one per line
      --domain NAME          RDP domain (native backend)
  -k, --keyfile FILE|DIR     SSH private key file/directory or VNC password file
  -m, --config FILE          OpenVPN configuration file

Execution:
  -p, --port PORT            Override the mode's default port
  -n, --number COUNT         Concurrent workers (default: 5; max: 256)
  -t, --timeout SECONDS      Per-process timeout (default: 15)
  -d, --discover             Find open service ports with Nmap first
      --backend NAME         Authentication backend: process or native (default: process)
      --strict-host-keys     Require known SSH host keys (default: accept-new)
      --known-hosts FILE     Use an explicit SSH known-hosts file
      --ignore-rdp-cert      Ignore the RDP server certificate (not recommended)
      --nmap PATH            Nmap executable (default: nmap)
      --ssh-client PATH      OpenSSH client (default: ssh)
      --rdp-client PATH      FreeRDP client (default: xfreerdp)
      --openvpn-client PATH  OpenVPN client (default: openvpn)
      --vnc-client PATH      VNC viewer (default: vncviewer)
  -l, --log FILE             Attempt log (default: crowbar.log)
  -o, --output FILE          Status and success output (default: crowbar.out)
  -v, --verbose              Print target progress
  -q, --quiet                Suppress progress messages
  -h, --help                 Show this help
      --version              Show version

Safety:
  Use only on systems you own or are explicitly authorized to assess. Passwords
  are not written to Crowbar's log/output files, but RDP passes a password as a
  process argument and OpenVPN uses a temporary credentials file.
)";
}

unsigned parse_unsigned(const std::string& text, const std::string& label) {
    std::size_t used = 0;
    unsigned long value = 0;
    try {
        value = std::stoul(text, &used);
    } catch (...) {
        throw std::invalid_argument(label + " must be a positive integer");
    }
    if (used != text.size() || value > std::numeric_limits<unsigned>::max()) {
        throw std::invalid_argument("invalid " + label + ": " + text);
    }
    return static_cast<unsigned>(value);
}

Options parse_options(int argc, char** argv) {
    Options options;
    auto value_after = [&](int& index, const std::string& option) -> std::string {
        if (index + 1 >= argc) throw std::invalid_argument("missing value for " + option);
        return argv[++index];
    };

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            print_help(std::cout);
            std::exit(0);
        } else if (arg == "--version") {
            std::cout << "Crowbar 5.0.0\n";
            std::exit(0);
        } else if (arg == "-b" || arg == "--brute") {
            const auto mode = value_after(i, arg);
            if (mode == "openvpn") options.mode = Mode::OpenVpn;
            else if (mode == "rdp") options.mode = Mode::Rdp;
            else if (mode == "ssh") options.mode = Mode::Ssh;
            else if (mode == "sshkey") options.mode = Mode::SshKey;
            else if (mode == "vnckey") options.mode = Mode::VncKey;
            else throw std::invalid_argument("unsupported mode: " + mode);
            options.mode_set = true;
        } else if (arg == "-s" || arg == "--server") {
            std::string targets = value_after(i, arg);
            std::size_t start = 0;
            while (start <= targets.size()) {
                const auto comma = targets.find(',', start);
                options.target_expressions.push_back(trim(targets.substr(
                    start, comma == std::string::npos ? std::string::npos : comma - start)));
                if (comma == std::string::npos) break;
                start = comma + 1;
            }
        } else if (arg == "-S" || arg == "--serverfile") {
            options.target_file = value_after(i, arg);
        } else if (arg == "-u" || arg == "--username") {
            options.username = value_after(i, arg);
        } else if (arg == "-U" || arg == "--usernamefile") {
            options.username_file = value_after(i, arg);
        } else if (arg == "--domain") {
            options.domain = value_after(i, arg);
        } else if (arg == "-c" || arg == "--passwd") {
            options.password = value_after(i, arg);
        } else if (arg == "-C" || arg == "--passwdfile") {
            options.password_file = value_after(i, arg);
        } else if (arg == "-k" || arg == "--keyfile") {
            options.key_file = value_after(i, arg);
        } else if (arg == "-m" || arg == "--config") {
            options.vpn_config = value_after(i, arg);
        } else if (arg == "-p" || arg == "--port") {
            options.port = parse_unsigned(value_after(i, arg), "port");
        } else if (arg == "-n" || arg == "--number") {
            options.threads = parse_unsigned(value_after(i, arg), "worker count");
        } else if (arg == "-t" || arg == "--timeout") {
            options.timeout_seconds = parse_unsigned(value_after(i, arg), "timeout");
        } else if (arg == "-l" || arg == "--log") {
            options.log_path = value_after(i, arg);
        } else if (arg == "-o" || arg == "--output") {
            options.output_path = value_after(i, arg);
        } else if (arg == "-d" || arg == "--discover") {
            options.discover = true;
        } else if (arg == "--backend") {
            const auto backend = value_after(i, arg);
            if (backend == "process") options.backend = Backend::Process;
            else if (backend == "native") options.backend = Backend::Native;
            else throw std::invalid_argument("backend must be process or native");
            options.backend_set = true;
        } else if (arg == "-q" || arg == "--quiet") {
            options.quiet = true;
        } else if (arg == "-v" || arg == "--verbose") {
            options.verbose = true;
        } else if (arg == "--strict-host-keys") {
            options.strict_host_keys = true;
        } else if (arg == "--known-hosts") {
            options.known_hosts = value_after(i, arg);
        } else if (arg == "--ignore-rdp-cert") {
            options.ignore_rdp_cert = true;
        } else if (arg == "--nmap") {
            options.nmap = value_after(i, arg);
        } else if (arg == "--ssh-client") {
            options.ssh = value_after(i, arg);
        } else if (arg == "--rdp-client") {
            options.rdp = value_after(i, arg);
        } else if (arg == "--openvpn-client") {
            options.openvpn = value_after(i, arg);
        } else if (arg == "--vnc-client") {
            options.vnc = value_after(i, arg);
        } else {
            throw std::invalid_argument("unknown option: " + arg);
        }
    }

    if (!options.mode_set) throw std::invalid_argument("select a mode with -b");
    if (options.target_file && !options.target_expressions.empty()) {
        throw std::invalid_argument("use either -s or -S, not both");
    }
    if (!options.target_file && options.target_expressions.empty()) {
        throw std::invalid_argument("provide targets with -s or -S");
    }
    if (options.threads == 0 || options.threads > 256) {
        throw std::invalid_argument("worker count must be between 1 and 256");
    }
    if (options.timeout_seconds == 0 || options.timeout_seconds > 3600) {
        throw std::invalid_argument("timeout must be between 1 and 3600 seconds");
    }
    if (options.port && (*options.port == 0 || *options.port > 65535)) {
        throw std::invalid_argument("port must be between 1 and 65535");
    }
    if (options.log_path == options.output_path) {
        throw std::invalid_argument("log and output paths must be different");
    }

    if (options.mode == Mode::Ssh && !options.backend_set) options.backend = Backend::Native;
    if (options.mode == Mode::Ssh && options.backend != Backend::Native) {
        throw std::invalid_argument("SSH password mode requires the native backend");
    }
    if (options.mode == Mode::VncKey && options.backend == Backend::Native) {
        throw std::invalid_argument("VNC currently requires the process backend");
    }
    if (!options.domain.empty() &&
        (options.mode != Mode::Rdp || options.backend != Backend::Native)) {
        throw std::invalid_argument("--domain requires RDP with the native backend");
    }
    if (options.known_hosts && options.mode != Mode::Ssh && options.mode != Mode::SshKey) {
        throw std::invalid_argument("--known-hosts requires an SSH mode");
    }

    const bool needs_user = options.mode == Mode::OpenVpn || options.mode == Mode::Rdp ||
                            options.mode == Mode::Ssh || options.mode == Mode::SshKey;
    const bool needs_password = options.mode == Mode::OpenVpn || options.mode == Mode::Rdp ||
                                options.mode == Mode::Ssh;
    if (needs_user && !options.username && !options.username_file) {
        throw std::invalid_argument("this mode requires -u or -U");
    }
    if (needs_password && !options.password && !options.password_file) {
        throw std::invalid_argument("this mode requires -c or -C");
    }
    if ((options.mode == Mode::SshKey || options.mode == Mode::VncKey) && !options.key_file) {
        throw std::invalid_argument("this mode requires -k");
    }
    if (options.mode == Mode::OpenVpn && !options.vpn_config) {
        throw std::invalid_argument("OpenVPN mode requires -m");
    }
    return options;
}

std::vector<std::string> read_lines(const fs::path& path, const std::string& kind) {
    std::ifstream input(path);
    if (!input) throw std::runtime_error("cannot open " + kind + " file: " + path.string());
    std::vector<std::string> lines;
    std::string line;
    while (std::getline(input, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!line.empty()) lines.push_back(line);
    }
    return lines;
}

std::vector<std::string> load_targets(const Options& options) {
    auto expressions = options.target_expressions;
    if (options.target_file) {
        expressions = read_lines(*options.target_file, "target");
    }
    std::vector<std::string> expanded;
    for (const auto& expression : expressions) {
        std::size_t start = 0;
        while (start <= expression.size()) {
            const auto comma = expression.find(',', start);
            const auto part = trim(expression.substr(
                start, comma == std::string::npos ? std::string::npos : comma - start));
            if (!part.empty()) expanded.push_back(part);
            if (comma == std::string::npos) break;
            start = comma + 1;
        }
    }
    return crowbar::expand_targets(expanded);
}

unsigned default_port(Mode mode) {
    switch (mode) {
        case Mode::OpenVpn: return 443;
        case Mode::Rdp: return 3389;
        case Mode::Ssh: return 22;
        case Mode::SshKey: return 22;
        case Mode::VncKey: return 5901;
    }
    return 0;
}

std::string mode_name(Mode mode) {
    switch (mode) {
        case Mode::OpenVpn: return "OPENVPN";
        case Mode::Rdp: return "RDP";
        case Mode::Ssh: return "SSH";
        case Mode::SshKey: return "SSH";
        case Mode::VncKey: return "VNC";
    }
    return "UNKNOWN";
}

std::vector<std::string> read_credentials(const std::optional<std::string>& single,
                                          const std::optional<fs::path>& file,
                                          const std::string& label) {
    std::vector<std::string> values;
    if (single) values.push_back(*single);
    else if (file) values = read_lines(*file, label);
    if (values.empty()) throw std::invalid_argument(label + " input is empty");
    for (const auto& value : values) {
        if (value.find('\n') != std::string::npos || value.find('\r') != std::string::npos) {
            throw std::invalid_argument(label + " values cannot contain newline characters");
        }
    }
    return values;
}

std::vector<fs::path> collect_keys(const fs::path& root) {
    if (!fs::exists(root)) throw std::runtime_error("key path does not exist: " + root.string());
    std::vector<fs::path> keys;
    if (fs::is_regular_file(root)) {
        keys.push_back(root);
    } else if (fs::is_directory(root)) {
        for (const auto& entry : fs::recursive_directory_iterator(
                 root, fs::directory_options::skip_permission_denied)) {
            if (entry.is_regular_file() && entry.path().extension() != ".pub") {
                keys.push_back(entry.path());
            }
        }
    } else {
        throw std::runtime_error("key path must be a regular file or directory");
    }
    std::sort(keys.begin(), keys.end());
    if (keys.empty()) throw std::runtime_error("no usable key files found");
    return keys;
}

void append_job(std::vector<Job>& jobs, Job job) {
    if (jobs.size() >= kMaxAttempts) {
        throw std::length_error("attempt plan exceeds the 200000-attempt safety limit");
    }
    jobs.push_back(std::move(job));
}

std::vector<Job> build_jobs(const Options& options, const std::vector<std::string>& targets) {
    std::vector<Job> jobs;
    const unsigned port = options.port.value_or(default_port(options.mode));
    (void)port;

    if (options.mode == Mode::SshKey) {
        const auto users = read_credentials(options.username, options.username_file, "username");
        const auto keys = collect_keys(*options.key_file);
        for (const auto& target : targets) {
            for (const auto& user : users) {
                for (const auto& key : keys) {
                    append_job(jobs, Job{options.mode, target, user, {}, key, {}, {}});
                }
            }
        }
    } else if (options.mode == Mode::VncKey) {
        if (!fs::is_regular_file(*options.key_file)) {
            throw std::runtime_error("VNC mode requires one password file");
        }
        for (const auto& target : targets) {
            append_job(jobs, Job{options.mode, target, {}, {}, *options.key_file, {}, {}});
        }
    } else {
        const auto users = read_credentials(options.username, options.username_file, "username");
        const auto passwords = read_credentials(options.password, options.password_file, "password");
        const fs::path vpn_config = options.vpn_config.value_or(fs::path{});
        if (options.mode == Mode::OpenVpn && !fs::is_regular_file(vpn_config)) {
            throw std::runtime_error("OpenVPN configuration file does not exist: " + vpn_config.string());
        }
        for (const auto& target : targets) {
            for (const auto& user : users) {
                for (std::size_t password_index = 0; password_index < passwords.size(); ++password_index) {
                    Job job{options.mode, target, user, passwords[password_index], {}, vpn_config, {}};
                    job.credential_ref = "password#" + std::to_string(password_index + 1);
                    append_job(jobs, std::move(job));
                }
            }
        }
    }
    if (jobs.empty()) throw std::invalid_argument("the selected inputs produced no attempts");
    return jobs;
}

ProcessResult run_process(const std::string& executable,
                          const std::vector<std::string>& arguments,
                          unsigned timeout_seconds,
                          const std::string& stop_on_output = {}) {
    int pipe_fds[2];
    // Atomic CLOEXEC avoids another worker spawning a client between pipe()
    // and fcntl(), which could otherwise inherit this attempt's descriptors.
    if (pipe2(pipe_fds, O_CLOEXEC) != 0) {
        throw std::runtime_error("could not create process output pipe");
    }

    std::vector<char*> argv;
    argv.reserve(arguments.size() + 2);
    argv.push_back(const_cast<char*>(executable.c_str()));
    for (const auto& argument : arguments) argv.push_back(const_cast<char*>(argument.c_str()));
    argv.push_back(nullptr);

    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) {
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        throw std::runtime_error("could not prepare external client process");
    }
    int action_error = posix_spawn_file_actions_addopen(
        &actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    if (action_error == 0) action_error = posix_spawn_file_actions_adddup2(&actions, pipe_fds[1], STDOUT_FILENO);
    if (action_error == 0) action_error = posix_spawn_file_actions_adddup2(&actions, pipe_fds[1], STDERR_FILENO);
    if (action_error == 0) action_error = posix_spawn_file_actions_addclose(&actions, pipe_fds[0]);
    if (action_error == 0) action_error = posix_spawn_file_actions_addclose(&actions, pipe_fds[1]);
    if (action_error != 0) {
        posix_spawn_file_actions_destroy(&actions);
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        throw std::runtime_error("could not configure external client I/O");
    }

    posix_spawnattr_t attributes;
    if (posix_spawnattr_init(&attributes) != 0) {
        posix_spawn_file_actions_destroy(&actions);
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        throw std::runtime_error("could not prepare external client process group");
    }
    const int flag_error = posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETPGROUP);
    const int group_error = flag_error == 0 ? posix_spawnattr_setpgroup(&attributes, 0) : flag_error;
    if (group_error != 0) {
        posix_spawnattr_destroy(&attributes);
        posix_spawn_file_actions_destroy(&actions);
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        throw std::runtime_error("could not configure external client process group");
    }

    pid_t child = -1;
    const int spawn_error = posix_spawnp(&child, executable.c_str(), &actions, &attributes,
                                         argv.data(), environ);
    posix_spawnattr_destroy(&attributes);
    posix_spawn_file_actions_destroy(&actions);
    if (spawn_error != 0) {
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        throw std::runtime_error("could not start " + executable + ": " +
                                 std::string(std::strerror(spawn_error)));
    }

    close(pipe_fds[1]);
    const int old_flags = fcntl(pipe_fds[0], F_GETFL, 0);
    if (old_flags < 0 || fcntl(pipe_fds[0], F_SETFL, old_flags | O_NONBLOCK) < 0) {
        kill(-child, SIGKILL);
        waitpid(child, nullptr, 0);
        close(pipe_fds[0]);
        throw std::runtime_error("could not configure process output pipe");
    }

    ProcessResult result;
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::seconds(timeout_seconds);
    bool child_done = false;
    bool pipe_done = false;
    int status = 0;
    std::array<char, 4096> buffer{};

    while (!child_done || !pipe_done) {
        if (cancellation_requested()) {
            terminate_process_group(child, status);
            close(pipe_fds[0]);
            throw OperationCancelled{};
        }
        pollfd descriptor{pipe_fds[0], static_cast<short>(POLLIN | POLLHUP), 0};
        poll(&descriptor, 1, 50);
        if (descriptor.revents & (POLLIN | POLLHUP)) {
            while (true) {
                const ssize_t count = read(pipe_fds[0], buffer.data(), buffer.size());
                if (count > 0) {
                    const auto available = kMaxCapturedOutput - result.output.size();
                    result.output.append(buffer.data(), std::min<std::size_t>(
                        available, static_cast<std::size_t>(count)));
                } else {
                    if (count == 0) pipe_done = true;
                    else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) pipe_done = true;
                    break;
                }
            }
        }

        if (!child_done) {
            const pid_t waited = waitpid(child, &status, WNOHANG);
            if (waited == child) child_done = true;
        }
        if (!child_done && !stop_on_output.empty() && contains(result.output, stop_on_output)) {
            terminate_process_group(child, status);
            break;
        }
        if (std::chrono::steady_clock::now() >= deadline && (!child_done || !pipe_done)) {
            result.timed_out = true;
            kill(-child, SIGKILL);
            waitpid(child, &status, 0);
            break;
        }
        if (child_done && !pipe_done) {
            pollfd drain{pipe_fds[0], static_cast<short>(POLLIN | POLLHUP), 0};
            poll(&drain, 1, 20);
            if (drain.revents & (POLLIN | POLLHUP)) {
                const ssize_t count = read(pipe_fds[0], buffer.data(), buffer.size());
                if (count > 0) {
                    const auto available = kMaxCapturedOutput - result.output.size();
                    result.output.append(buffer.data(), std::min<std::size_t>(
                        available, static_cast<std::size_t>(count)));
                } else if (count == 0) {
                    pipe_done = true;
                }
            } else {
                pipe_done = true;
            }
        }
    }
    close(pipe_fds[0]);
    if (WIFEXITED(status)) result.exit_code = WEXITSTATUS(status);
    else if (WIFSIGNALED(status)) result.exit_code = 128 + WTERMSIG(status);
    return result;
}

class TemporaryCredentials {
public:
    TemporaryCredentials(const std::string& username, const std::string& password) {
        std::string pattern = (fs::temp_directory_path() / "crowbar-auth-XXXXXX").string();
        std::vector<char> writable(pattern.begin(), pattern.end());
        writable.push_back('\0');
        const int fd = mkstemp(writable.data());
        if (fd < 0) throw std::runtime_error("could not create temporary credential file");
        path_ = writable.data();
        fchmod(fd, S_IRUSR | S_IWUSR);
        const std::string contents = username + "\n" + password + "\n";
        std::size_t written = 0;
        while (written < contents.size()) {
            const ssize_t count = write(fd, contents.data() + written, contents.size() - written);
            if (count < 0) {
                close(fd);
                unlink(path_.c_str());
                throw std::runtime_error("could not write temporary credential file");
            }
            written += static_cast<std::size_t>(count);
        }
        close(fd);
    }
    ~TemporaryCredentials() { if (!path_.empty()) unlink(path_.c_str()); }
    TemporaryCredentials(const TemporaryCredentials&) = delete;
    TemporaryCredentials& operator=(const TemporaryCredentials&) = delete;
    const std::string& path() const { return path_; }

private:
    std::string path_;
};

void terminate_process_group(pid_t child, int& status) {
    kill(-child, SIGTERM);
    const auto grace_deadline = std::chrono::steady_clock::now() +
                                std::chrono::milliseconds(250);
    bool reaped = false;
    while (std::chrono::steady_clock::now() < grace_deadline) {
        const pid_t waited = waitpid(child, &status, WNOHANG);
        if (waited == child || (waited < 0 && errno == ECHILD)) {
            reaped = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    kill(-child, SIGKILL);
    if (!reaped) waitpid(child, &status, 0);
}

std::vector<std::string> command_for(const Options& options, const Job& job,
                                     std::unique_ptr<TemporaryCredentials>& temporary,
                                     std::string& executable) {
    const unsigned port = options.port.value_or(default_port(job.mode));
    std::vector<std::string> args;
    switch (job.mode) {
        case Mode::Ssh:
            throw std::invalid_argument("SSH password attempts require the native backend");
        case Mode::SshKey:
            executable = options.ssh;
            args = {"-o", "BatchMode=yes", "-o", "NumberOfPasswordPrompts=0",
                    "-o", std::string("StrictHostKeyChecking=") +
                              (options.strict_host_keys ? "yes" : "accept-new"),
                    "-o", "PreferredAuthentications=publickey", "-o", "PasswordAuthentication=no",
                    "-o", "KbdInteractiveAuthentication=no", "-o", "IdentitiesOnly=yes",
                    "-o", "ConnectTimeout=" + std::to_string(options.timeout_seconds),
                    "-v", "-i", job.key_file.string(), "-p", std::to_string(port),
                    "--", job.username + "@" + job.target, "true"};
            if (options.known_hosts) {
                args.insert(args.begin(), "-o");
                args.insert(args.begin() + 1, "UserKnownHostsFile=" + options.known_hosts->string());
            }
            break;
        case Mode::Rdp:
            executable = options.rdp;
            args = {options.ignore_rdp_cert ? "/cert:ignore" : "/cert:deny",
                    "/v:" + job.target, "/port:" + std::to_string(port),
                    "/u:" + job.username, "/p:" + job.password,
                    "/sec:nla", "+auth-only"};
            break;
        case Mode::OpenVpn:
            executable = options.openvpn;
            temporary = std::make_unique<TemporaryCredentials>(job.username, job.password);
            args = {"--config", job.vpn_config.string(),
                    "--remote", job.target, std::to_string(port),
                    "--auth-user-pass", temporary->path(), "--auth-nocache",
                    "--auth-retry", "none", "--tls-exit", "--connect-retry-max", "1"};
            break;
        case Mode::VncKey:
            executable = options.vnc;
            args = {"-passwd", job.key_file.string(), job.target + "::" + std::to_string(port)};
            break;
    }
    return args;
}

bool succeeded(const Job& job, const ProcessResult& process) {
    if (process.timed_out && job.mode == Mode::SshKey) return false;
    switch (job.mode) {
        case Mode::Ssh:
            return false;
        case Mode::SshKey:
            return contains(process.output, "Authenticated to ") ||
                   (!process.timed_out && process.exit_code == 0);
        case Mode::Rdp:
            return contains(process.output, "Authentication only, exit status 0");
        case Mode::OpenVpn:
            return contains(process.output, "Initialization Sequence Completed");
        case Mode::VncKey:
            return contains(process.output, "Authentication successful");
    }
    return false;
}

bool config_has_disallowed_directive(const fs::path& path) {
    std::ifstream input(path);
    if (!input) throw std::runtime_error("cannot open OpenVPN configuration: " + path.string());
    std::string line;
    while (std::getline(input, line)) {
        const auto first = line.find_first_not_of(" \t");
        if (first == std::string::npos || line[first] == '#' || line[first] == ';') continue;
        std::istringstream row(line.substr(first));
        std::string directive;
        row >> directive;
        // Nested profiles can hide additional remotes and change enforced options.
        if (directive == "remote" || directive == "config") return true;
    }
    if (input.bad()) throw std::runtime_error("could not read OpenVPN configuration: " + path.string());
    return false;
}

std::vector<std::string> discover_targets(const Options& options,
                                         const std::vector<std::string>& targets,
                                         unsigned port) {
    const std::string scan_type = geteuid() == 0 ? "-sS" : "-sT";
    std::vector<std::string> open;
    constexpr std::size_t batch_size = 128;
    for (std::size_t offset = 0; offset < targets.size(); offset += batch_size) {
        std::vector<std::string> args = {"-n", "-Pn", "-T4", scan_type, "--open", "-p",
                                         std::to_string(port), "--max-retries=2", "-oG", "-"};
        const auto end = std::min(targets.size(), offset + batch_size);
        args.insert(args.end(), targets.begin() + static_cast<std::ptrdiff_t>(offset),
                    targets.begin() + static_cast<std::ptrdiff_t>(end));
        const auto result = run_process(options.nmap, args, std::max(60U, options.timeout_seconds));
        if (result.exit_code != 0 || result.timed_out) {
            throw std::runtime_error("Nmap discovery failed or timed out");
        }
        std::istringstream output(result.output);
        std::string line;
        const std::string open_marker = std::to_string(port) + "/open/";
        while (std::getline(output, line)) {
            if (line.rfind("Host:", 0) != 0 || line.find(open_marker) == std::string::npos) continue;
            std::istringstream fields(line);
            std::string host_word;
            std::string ip;
            fields >> host_word >> ip;
            if (!ip.empty()) open.push_back(ip);
        }
    }
    std::sort(open.begin(), open.end());
    open.erase(std::unique(open.begin(), open.end()), open.end());
    return open;
}

std::string job_label(const Job& job) {
    std::string label = mode_name(job.mode) + " " + job.target;
    if (!job.username.empty()) label += " user=" + job.username;
    if (!job.key_file.empty()) label += " key=" + job.key_file.string();
    if (!job.credential_ref.empty()) label += " candidate=" + job.credential_ref;
    return label;
}

std::unique_ptr<crowbar::IAuthEngine> native_engine_for(const Options& options) {
    switch (options.mode) {
        case Mode::Ssh:
        case Mode::SshKey: {
            crowbar::SshEngineOptions engine_options;
            engine_options.host_key_policy = options.strict_host_keys
                                                 ? crowbar::SshHostKeyPolicy::Strict
                                                 : crowbar::SshHostKeyPolicy::AcceptNew;
            if (options.known_hosts) engine_options.known_hosts = *options.known_hosts;
            return crowbar::make_native_ssh_engine(engine_options);
        }
        case Mode::Rdp: {
            crowbar::RdpEngineOptions engine_options;
            engine_options.certificate_policy = options.ignore_rdp_cert
                                                    ? crowbar::RdpCertificatePolicy::InsecureIgnore
                                                    : crowbar::RdpCertificatePolicy::Strict;
            return crowbar::make_native_rdp_engine(engine_options);
        }
        case Mode::OpenVpn: {
            crowbar::OpenVpnEngineOptions engine_options;
            engine_options.profile = *options.vpn_config;
            return crowbar::make_native_openvpn_engine(engine_options);
        }
        case Mode::VncKey:
            break;
    }
    throw std::invalid_argument("native backend is not available for this mode");
}

crowbar::Attempt native_attempt(const Options& options, const Job& job) {
    crowbar::Attempt attempt;
    attempt.host = job.target;
    attempt.port = static_cast<std::uint16_t>(options.port.value_or(default_port(job.mode)));
    attempt.username = job.username;
    attempt.domain = options.domain;
    attempt.secret = job.password;
    attempt.credential_file = job.key_file;
    attempt.credential_ref = job.credential_ref;
    attempt.timeout = std::chrono::seconds(options.timeout_seconds);
    switch (job.mode) {
        case Mode::Ssh:
            attempt.protocol = crowbar::Protocol::Ssh;
            attempt.credential_kind = crowbar::CredentialKind::Password;
            break;
        case Mode::SshKey:
            attempt.protocol = crowbar::Protocol::Ssh;
            attempt.credential_kind = crowbar::CredentialKind::PrivateKey;
            break;
        case Mode::Rdp:
            attempt.protocol = crowbar::Protocol::Rdp;
            attempt.credential_kind = crowbar::CredentialKind::Password;
            break;
        case Mode::OpenVpn:
            attempt.protocol = crowbar::Protocol::OpenVpn;
            attempt.credential_kind = crowbar::CredentialKind::Password;
            break;
        case Mode::VncKey:
            throw std::invalid_argument("VNC currently requires the process backend");
    }
    return attempt;
}

bool run_native_job(const Options& options, const Job& job, Logger& logger,
                    std::stop_token stop) {
    auto engine = native_engine_for(options);
    if (engine->descriptor().state != crowbar::BackendState::Operational) {
        throw std::runtime_error(engine->descriptor().detail);
    }
    const auto result = engine->authenticate(native_attempt(options, job), stop);
    if (result.outcome == crowbar::Outcome::BackendUnavailable ||
        result.outcome == crowbar::Outcome::BackendError) {
        throw std::runtime_error(result.detail);
    }
    if (result.authenticated()) {
        logger.result("SUCCESS " + job_label(job));
        return true;
    }
    if (options.verbose) {
        std::string outcome(crowbar::to_string(result.outcome));
        std::transform(outcome.begin(), outcome.end(), outcome.begin(), [](unsigned char character) {
            return static_cast<char>(std::toupper(character));
        });
        logger.status(outcome + " " + job_label(job) + ": " + result.detail, !options.quiet);
    }
    return false;
}

bool run_job(const Options& options, const Job& job, Logger& logger, std::stop_token stop) {
    logger.attempt("ATTEMPT " + job_label(job));
    if (options.backend == Backend::Native) return run_native_job(options, job, logger, stop);
    if (options.verbose && !options.quiet) {
        logger.status("Trying " + job_label(job));
    }
    std::unique_ptr<TemporaryCredentials> temporary;
    std::string executable;
    const auto args = command_for(options, job, temporary, executable);
    std::string stop_on_output;
    if (job.mode == Mode::OpenVpn) stop_on_output = "Initialization Sequence Completed";
    else if (job.mode == Mode::VncKey) stop_on_output = "Authentication successful";
    const auto process = run_process(executable, args, options.timeout_seconds, stop_on_output);
    const bool success = succeeded(job, process);
    if (success) {
        logger.result("SUCCESS " + job_label(job));
    } else if (options.verbose) {
        std::string outcome = process.timed_out ? "TIMEOUT" : "FAILED";
        logger.status(outcome + " " + job_label(job), !options.quiet);
    }
    return success;
}

RunSummary run_jobs(const Options& options, std::vector<Job> jobs, Logger& logger) {
    std::deque<Job> queue(jobs.begin(), jobs.end());
    std::mutex queue_mutex;
    std::atomic<std::size_t> attempted{0};
    std::atomic<std::size_t> successes{0};
    std::atomic<std::size_t> errors{0};
    std::atomic<std::size_t> cancelled{0};
    const std::size_t worker_count = std::min<std::size_t>(options.threads, queue.size());

    if (!options.quiet) {
        logger.status("Queued " + std::to_string(queue.size()) + " authentication attempts");
    }
    std::stop_source campaign_stop;
    std::jthread cancellation_watcher([&](const std::stop_token token) {
        while (!token.stop_requested()) {
            if (cancellation_requested()) {
                campaign_stop.request_stop();
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
    });

    std::vector<std::thread> workers;
    workers.reserve(worker_count);
    for (std::size_t i = 0; i < worker_count; ++i) {
        workers.emplace_back([&] {
            while (!cancellation_requested()) {
                Job job;
                {
                    std::lock_guard<std::mutex> lock(queue_mutex);
                    if (queue.empty()) break;
                    job = std::move(queue.front());
                    queue.pop_front();
                }
                try {
                    if (run_job(options, job, logger, campaign_stop.get_token())) ++successes;
                    ++attempted;
                } catch (const OperationCancelled&) {
                    ++attempted;
                    ++cancelled;
                    try {
                        logger.status("CANCELLED " + job_label(job), !options.quiet);
                    } catch (const std::exception& logging_error) {
                        std::cerr << "crowbar: " << logging_error.what() << '\n';
                    }
                } catch (const std::exception& error) {
                    ++errors;
                    try {
                        logger.status("ERROR " + job_label(job) + ": " + error.what(), !options.quiet);
                    } catch (const std::exception& logging_error) {
                        std::cerr << "crowbar: " << logging_error.what() << '\n';
                    }
                    ++attempted;
                }
            }
        });
    }
    for (auto& worker : workers) worker.join();
    campaign_stop.request_stop();
    cancellation_watcher.request_stop();
    cancellation_watcher.join();

    std::string summary = "Complete: " + std::to_string(attempted.load()) + " attempts, " +
                          std::to_string(successes.load()) + " successes, " +
                          std::to_string(errors.load()) + " execution errors";
    if (cancelled.load() != 0) {
        summary += ", " + std::to_string(cancelled.load()) + " cancelled";
    }
    logger.status(summary);
    return RunSummary{attempted.load(), successes.load(), errors.load(), cancelled.load()};
}

int main_impl(int argc, char** argv) {
    const Options options = parse_options(argc, argv);
    Logger logger(options.log_path, options.output_path);
    const unsigned port = options.port.value_or(default_port(options.mode));

    if (!options.quiet) {
        logger.status("Crowbar 5.0.0 | mode=" + mode_name(options.mode) + " | port=" +
                      std::to_string(port));
    }

    if (options.backend == Backend::Native) {
        const auto engine = native_engine_for(options);
        if (engine->descriptor().state != crowbar::BackendState::Operational) {
            throw std::runtime_error(engine->descriptor().detail);
        }
    }

    if (options.mode == Mode::OpenVpn && options.backend == Backend::Process && geteuid() != 0) {
        throw std::runtime_error("OpenVPN process mode requires root privileges for tunnel setup");
    }
    if (options.mode == Mode::OpenVpn && options.backend == Backend::Process &&
        config_has_disallowed_directive(*options.vpn_config)) {
        throw std::runtime_error(
            "remove remote and nested config directives from the OpenVPN config; "
            "Crowbar supplies and enforces the target");
    }

    auto targets = load_targets(options);
    if (options.discover) {
        if (!options.quiet) logger.status("Running Nmap discovery on " +
                                          std::to_string(targets.size()) + " target addresses");
        targets = discover_targets(options, targets, port);
        if (targets.empty()) {
            logger.status("Discovery found no hosts with the selected port open");
            return 0;
        }
    }

    auto jobs = build_jobs(options, targets);
    const auto summary = run_jobs(options, std::move(jobs), logger);
    if (cancellation_requested()) return cancellation_exit_status();
    return summary.errors == 0 ? 0 : 1;
}

}  // namespace

int main(int argc, char** argv) {
    try {
        install_signal_handlers();
        return main_impl(argc, argv);
    } catch (const OperationCancelled&) {
        std::cerr << "crowbar: cancelled by signal " << g_cancellation_signal << '\n';
        return cancellation_exit_status();
    } catch (const std::exception& error) {
        std::cerr << "crowbar: " << error.what() << '\n';
        return 2;
    }
}
