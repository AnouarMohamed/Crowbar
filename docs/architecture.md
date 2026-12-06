# Architecture

Crowbar is a credential brute-force tool for authorized penetration testing. This document describes how the C++ implementation turns a scoped target and supplied candidate credentials or keys into authentication attempts and results.

## Role alongside general-purpose crackers

I use Crowbar as a specialized penetration-testing companion to broad tools such as Hydra. Crowbar's clearest protocol-level distinction is its OpenVPN mode. It also drives OpenSSH, FreeRDP, and a VNC viewer with candidate key/password files. Hydra's current service list includes RDP, SSH, SSH-key authentication, and VNC, so Crowbar does not claim those protocols are absent from Hydra; it offers a different client-driven workflow for them. [Hydra's current module list](https://github.com/vanhauser-thc/thc-hydra/blob/master/hydra.1)

## Source layout

| Path | Responsibility |
| --- | --- |
| `CMakeLists.txt` | C++20 build, executable, portable libraries, installation, and CTest targets. |
| `include/crowbar/core.hpp` | Public declarations for IPv4 target expansion. |
| `src/core.cpp` | Portable IPv4 parsing, CIDR/range/wildcard expansion, deduplication, and expansion limits. |
| `include/crowbar/engine.hpp` | Shared authentication attempts, structured outcomes, cancellation, and backend metadata. |
| `src/engines/` | Operational libssh/FreeRDP adapters, OpenVPN scaffold, and backend registry. Native engines are selected with `--backend native`; OpenVPN is not yet operational. |
| `src/main.cpp` | CLI parsing, validation, job planning, process management, worker threads, logging, and service modes. |
| `tests/core_tests.cpp` | Unit tests for target expansion and validation. |
| `tests/engine_tests.cpp` | Network-free tests for validation, outcomes, cancellation, and backend state. |
| `images/` | Project screenshots. |

## Runtime flow

1. `parse_options()` parses the mode, target source, credentials, client paths, timeout, worker count, and output paths.
2. The program validates required inputs, ports, worker count, and timeout.
3. `load_targets()` loads target expressions and expands each into IPv4 addresses. Duplicate addresses are removed while preserving first-seen order.
4. If discovery is enabled, Nmap scans the expanded targets in batches of 128 and Crowbar retains addresses with the selected port open.
5. `build_jobs()` creates the per-target brute-force plan from the supplied usernames, passwords, and key files. It rejects plans larger than 200,000 attempts.
6. `run_jobs()` places jobs in a shared queue and starts up to the configured number of workers.
7. Each worker either builds an argument vector and launches the selected process client, or invokes the selected native engine with a campaign stop token. Process output is captured with a timeout; native engines enforce their own deadlines and cancellation APIs.
8. Mode-specific logic determines success. Crowbar logs attempts and candidate references without passwords and writes successful results without passwords.

## Target expansion

`expand_target()` supports:

- One IPv4 address, such as `192.0.2.10`.
- CIDR notation, such as `192.0.2.0/28`.
- An inclusive address range, such as `192.0.2.10-192.0.2.20`.
- IPv4 wildcard octets, such as `192.0.2.*` or `192.0.*.*`.

The code validates IPv4 addresses and prefix lengths. It caps one or more combined expressions at 65,536 unique addresses. It expands CIDR blocks literally and does not omit network or broadcast addresses.

## Process execution

Crowbar uses `posix_spawnp`; it does not invoke a shell. This keeps option values and paths as individual arguments. Child stdin is `/dev/null`, and an atomic close-on-exec pipe merges stdout and stderr without leaking descriptors to concurrent spawns. The parent polls the pipe and child process, captures at most 1 MiB of output, and kills the child process group at timeout. OpenVPN and VNC clients are also stopped promptly after their explicit success message to avoid leaving a tunnel or desktop session active. `SIGINT` and `SIGTERM` request coordinated cancellation: workers stop dequeuing, active process groups are terminated and reaped, and the CLI returns the corresponding signal-based status.

Client output is used for result classification in RDP, OpenVPN, and VNC modes. OpenSSH uses its exit status. Because client output can change between versions or locales, text-based classifications may require updates when clients change.

## Mode behavior

### SSH key authentication

The SSH mode invokes OpenSSH with password and keyboard-interactive authentication disabled, agent/key discovery disabled, and the selected private key explicit. By default, `StrictHostKeyChecking=accept-new` accepts a new host key and records it in the user's known-hosts file; changed keys are rejected. `--strict-host-keys` requires a key already trusted by OpenSSH. Crowbar uses OpenSSH's verbose `Authenticated to` message or a successful exit status to detect authentication. The remote `true` command can still fail after authentication if the account policy disallows command execution.

### RDP

The RDP mode invokes FreeRDP in NLA-only authentication mode. It uses the configured target, port, username, and password. `/cert:deny` is enforced unless `--ignore-rdp-cert` is explicitly supplied. Only the explicit authentication-only success message counts as success; internal errors, access-privilege errors, and a zero exit status alone do not.

### OpenVPN

The OpenVPN mode requires root privileges, rejects configuration files containing `remote` or nested `config` directives, and writes one username/password pair to a private temporary file. The profile is loaded first, then Crowbar enforces the target, noninteractive authentication failure, and one connection try. The temporary file is removed after the attempt. A line containing `Initialization Sequence Completed` is treated as success.

### VNC

The VNC mode invokes the configured viewer with one password file and a `host::port` endpoint, which expresses a TCP port directly in TigerVNC-style clients. It detects success by searching output for `Authentication successful`, then terminates the viewer process group so a successful test does not leave a desktop session open. This mode does not enumerate VNC password files or directories.

## Concurrency and error reporting

The worker count is limited to 1–256. Each queued job is removed under a mutex, then run independently. Logger writes are synchronized. Exceptions raised while starting or processing a job are recorded as execution errors rather than silently discarded. The final summary reports attempts, successes, and execution errors.

