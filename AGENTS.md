# AGENTS.md

## Build and test

- Requires CMake 3.16+ and a C++20 compiler. The current CLI requires POSIX/Linux process APIs; portable libraries can be built on Windows with `-DCROWBAR_BUILD_LEGACY_CLI=OFF`. The native engine scaffolds do not yet introduce third-party build dependencies.
- Build: `cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j`
- Run all tests: `ctest --test-dir build --output-on-failure`
- Run one suite: `ctest --test-dir build -R '^core_tests$' --output-on-failure` or replace `core_tests` with `engine_tests` or `cli_smoke`.
- `tests/cli_smoke.sh` takes the Crowbar binary as its first argument; invoke it through CTest unless a direct run is needed.

## Architecture

- `src/main.cpp` is the executable entrypoint and currently owns CLI parsing, job planning, external-client process management, result classification, logging, and worker threads.
- `src/core.cpp` implements only IPv4/CIDR/range/wildcard expansion and is built separately as `crowbar_core`; keep target-expansion logic independently testable through `include/crowbar/core.hpp`.
- Operational authentication is still delegated to external Nmap, OpenSSH, FreeRDP, OpenVPN, and VNC viewer executables. These are runtime dependencies, not current build dependencies.
- `include/crowbar/engine.hpp` is the new protocol-neutral API. Native SSH/RDP/OpenVPN classes under `src/engines/` are scaffolds only: they must return `BackendUnavailable`, never simulated success. Follow `docs/native-architecture.md` when implementing them.

## Project-specific constraints

- Preserve argument-vector process launches through `posix_spawnp`; do not replace them with shell command construction.
- Never log passwords, full command lines containing secrets, or raw client output. Logs still contain sensitive targets, usernames, and key paths.
- `crowbar.log` and `crowbar.out` append in the current directory by default. Tests should redirect them with `-l` and `-o` into a temporary directory.
- Existing CTest suites use local fake clients and require neither network services nor root. Keep new unit/smoke tests deterministic and isolated; real-client tests need an explicitly provisioned local lab.
- The OpenVPN runtime path requires root and is not covered by the smoke suite. Do not run it as a routine build verification step.
- Images under `images/` show the legacy `crowbar.py` interface, including plaintext-password output. Do not treat them as documentation of the current C++ behavior.
