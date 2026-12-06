# AGENTS.md

## Build and test

- Requires CMake 3.16+ and a C++20 compiler. The current CLI requires POSIX/Linux process APIs; portable libraries can be built on Windows with `-DCROWBAR_BUILD_LEGACY_CLI=OFF`. libssh 0.11.5+ and FreeRDP 3.20.1+ are optional and auto-detected for native adapters.
- Build: `cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j`
- Run all tests: `ctest --test-dir build --output-on-failure`
- Run one suite: `ctest --test-dir build -R '^core_tests$' --output-on-failure` or replace `core_tests` with `engine_tests`, `native_ssh_smoke`, `native_rdp_tests`, or `cli_smoke`.
- `tests/cli_smoke.sh` takes the Crowbar binary as its first argument; invoke it through CTest unless a direct run is needed.

## Architecture

- `src/main.cpp` is the executable entrypoint and currently owns CLI parsing, job planning, external-client process management, result classification, logging, and worker threads.
- `src/core.cpp` implements only IPv4/CIDR/range/wildcard expansion and is built separately as `crowbar_core`; keep target-expansion logic independently testable through `include/crowbar/core.hpp`.
- The default `process` backend delegates to external Nmap, OpenSSH, FreeRDP, OpenVPN, and VNC viewer executables. Native SSH/RDP adapters use libraries instead; OpenVPN still requires the process backend.
- `include/crowbar/engine.hpp` is the protocol-neutral API. libssh and FreeRDP adapters are operational when compiled and are selected with `--backend native`. OpenVPN remains a scaffold and must never simulate success. Follow `docs/native-architecture.md`; `CROWBAR_FETCH_FREERDP=ON` builds pinned FreeRDP 3.34.1 sources when development files are absent. Use `docs/capabilities.md` as the authoritative feature and verification matrix before making release claims.

## Project-specific constraints

- Preserve argument-vector process launches through `posix_spawnp`; do not replace them with shell command construction.
- Never log passwords, full command lines containing secrets, or raw client output. Logs still contain sensitive targets, usernames, and key paths.
- `crowbar.log` and `crowbar.out` append in the current directory by default. Tests should redirect them with `-l` and `-o` into a temporary directory.
- Legacy CTest suites use local fake clients and require neither network services nor root. When libssh, `sshd`, `ssh-keygen`, and Python are available, `native_ssh_smoke` starts an isolated unprivileged loopback-only SSH server with generated keys; it never uses system SSH configuration or the user's known-hosts file. Keep tests deterministic and isolated.
- The OpenVPN runtime path requires root and is not covered by the smoke suite. Do not run it as a routine build verification step.
- Legacy Python screenshots were removed. Keep `images/crowbar-architecture.svg` aligned with the current native/process backend matrix; do not restore plaintext-password imagery.
