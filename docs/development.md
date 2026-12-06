# Development

## Build requirements

- C++20 compiler
- CMake 3.16 or later
- POSIX/Linux system APIs for the full CLI's process execution and cancellation
- Optional: libssh 0.11.5+ and FreeRDP 3.20.1+ for native adapters; libssh 0.12.2 and FreeRDP 3.34.1 are recommended
- Optional: `CROWBAR_FETCH_FREERDP=ON` fetches pinned FreeRDP 3.34.1 sources when development files are absent

The portable core and engine libraries build on Windows with `-DCROWBAR_BUILD_LEGACY_CLI=OFF`. Dependency options and upstream baselines are documented in [Native engine architecture](native-architecture.md); fetched sources are pinned, while system packages must meet the reviewed minimum versions.

Native protocol dependencies are build dependencies only for enabled adapters. External clients are runtime dependencies only for the selected process backend; install the client used for the mode under test and pass a custom executable path when needed. See the [capability matrix](capabilities.md) for released and unverified paths.

## Build and test

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

The current CTest suite covers target parsing and validation: address, CIDR, range, wildcard, deduplication, invalid values, overflow rejection, and expansion limits. Engine tests cover common validation, cancellation, structured outcomes, backend metadata, and the rule that native scaffolds cannot simulate success. When libssh and the local test prerequisites are present, `native_ssh_smoke` also starts an unprivileged loopback-only `sshd` with generated keys to test real key/password outcomes and strict/accept-new host verification without touching user or system SSH configuration. `native_rdp_tests` covers numeric result mapping, certificate-pin validation, and real loopback connection-refused handling. Real NLA success/account-policy tests require an isolated Windows Server fixture and are not simulated. The CLI smoke test uses fake local clients to exercise argument passing, output classification, Nmap parsing, secret redaction from Crowbar's files, noninteractive child stdin, process timeouts, execution-error exit statuses, owner-only output permissions, symbolic-link rejection, and signal-driven process-group cleanup; it does not connect to a service. OpenVPN's root-only execution path is not covered by that smoke test. Protocol modes still need corresponding isolated service fixtures for complete end-to-end validation; see the [capability matrix](capabilities.md).

## Install

```bash
cmake --install build
```

CMake installs the `crowbar` executable to its configured prefix. Use `cmake --install build --prefix /path` to select a non-default prefix.

## Design boundaries

- `crowbar_core` contains target expansion so it can be built and tested independently of authentication backends.
- `crowbar_engines` owns native protocol adapters and structured results; `src/main.cpp` owns option validation, job generation, backend dispatch, process management, logging, and concurrency.
- `posix_spawnp` accepts an argument vector; do not replace it with shell command construction.
- Avoid logging passwords, command lines containing secrets, or raw client output.
- Keep integration tests local, deterministic, and isolated from public targets.

