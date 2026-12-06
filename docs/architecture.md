# Architecture

Crowbar is a standalone offensive-security credential attack platform. Its architecture combines native, in-process protocol engines with process-backed compatibility drivers. This document describes the current implementation; released capabilities and verification boundaries are summarized in [Capability and verification matrix](capabilities.md).

## Source layout

| Path | Responsibility |
| --- | --- |
| `CMakeLists.txt` | C++20 build, optional native dependencies, executable, portable libraries, installation, and CTest targets |
| `include/crowbar/core.hpp` | Public IPv4 target-expansion declarations |
| `src/core.cpp` | Portable IPv4 parsing, CIDR/range/wildcard expansion, deduplication, and limits |
| `include/crowbar/engine.hpp` | Shared attempts, structured outcomes, cancellation, and backend metadata |
| `include/crowbar/native_engines.hpp` | Native engine options and factories |
| `src/engines/` | Operational libssh/FreeRDP adapters, OpenVPN scaffold, and backend registry |
| `src/main.cpp` | CLI validation, job planning, worker pool, backend dispatch, process management, and secure logging |
| `tests/` | Unit tests, fake-client CLI tests, and isolated native protocol tests |
| `images/` | Current architecture illustration, not legacy CLI screenshots |

## Runtime flow

1. `parse_options()` validates the mode, backend, targets, credentials, trust policy, limits, and output paths.
2. `load_targets()` expands and deduplicates IPv4 addresses while preserving first-seen order.
3. Optional Nmap discovery scans targets in batches of 128 and retains hosts with the selected port open.
4. `build_jobs()` creates target × username × password/key attempts and rejects plans above 200,000 jobs.
5. `run_jobs()` creates a bounded worker pool and a campaign stop source shared with native engines.
6. Each worker creates an independent protocol context and invokes either the native engine or process backend.
7. Results are classified, attributed to a non-secret candidate reference, and written to owner-only output files.
8. On cancellation, workers stop dequeuing, native connections are aborted, process groups are terminated and reaped, and the CLI returns the corresponding signal status.

## Target expansion

`expand_target()` supports single IPv4 addresses, CIDR blocks, inclusive ranges, and wildcard octets. `expand_targets()` combines expressions and removes duplicates. Parsing is portable, rejects signed/malformed/overflowing components, and caps combined expansion at 65,536 unique addresses. CIDR blocks include every address; network and broadcast addresses are not filtered.

## Native engines

### SSH

The libssh adapter uses fresh nonblocking sessions and explicit authentication calls. Password, private-key, and keyboard-interactive methods are supported by the engine API. Native key authentication imports the selected key directly and never uses the agent, default identities, or anonymous authentication as a substitute. Strict and accept-new host verification happens before credentials are sent, and `--known-hosts` selects an explicit trust store.

`SSH_AUTH_SUCCESS` is the only full authentication success. Denial, partial authentication, interaction requirements, local key-import errors, host-key failures, timeouts, cancellation, and transport/protocol failures remain distinct outcomes.

### RDP

The FreeRDP adapter enables NLA-only authentication with UI, gateway, smart-card, AAD, legacy security, prompts, and automatic reconnect disabled. It supports usernames, passwords, domains, and strict/TOFU/pinned/insecure certificate policies.

The Boolean return from `freerdp_connect()` is not treated as the auth-only verdict. Crowbar snapshots `freerdp_get_last_error()` and maps numeric codes to structured outcomes. `FREERDP_ERROR_SUCCESS` is the only authentication success; internal errors and insufficient privileges are not successes. Connection work is aborted with the public cross-thread cancellation API and joined before context cleanup.

### OpenVPN

OpenVPN 3 is currently an unavailable scaffold. It must not produce simulated results. The integration contract is documented in [Native engine architecture](native-architecture.md).

## Process backends

Process clients are launched with `posix_spawnp` and argument vectors, never shell command strings. Child stdin is `/dev/null`; an atomic close-on-exec pipe merges stdout and stderr without leaking descriptors to concurrent spawns. Output capture is limited to 1 MiB, and process groups are killed at timeout or cancellation.

Process-based RDP requires NLA and accepts only the explicit authentication-only success message. OpenVPN loads the profile first and then enforces the target and one connection try. VNC and OpenVPN clients are stopped after their explicit success messages. Output-based classification can vary with client version or locale; native SSH/RDP use protocol return values instead.

## Concurrency and reporting

The worker count is limited to 1–256. Queue access and logger writes are synchronized. Each attempt owns its protocol context. Execution errors are counted and return status `1`; authentication rejection alone is not an execution error. Cancellation returns `130` for `SIGINT` or `143` for `SIGTERM`.

Attempt and result files reject symbolic links and non-regular files, use `0600` permissions, and never contain passwords. Password-list jobs include a non-secret candidate reference for attribution.
