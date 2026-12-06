# Crowbar

**Crowbar is a standalone, full-fledged offensive-security credential attack platform for authorized penetration testing.** It provides native, in-process SSH and RDP attack engines alongside process-backed OpenVPN, SSH, RDP, and VNC compatibility modes. Crowbar is an independent tool, not a Hydra frontend and not merely an external-client orchestrator.

Crowbar submits candidate credentials, keys, and password files to scoped targets and records structured authentication outcomes. It does not recover passwords from hashes or decrypt captured traffic.

![Crowbar architecture](images/crowbar-architecture.svg)

## Current capabilities

| Module | Native engine | Process backend | Authentication behavior |
| --- | --- | --- | --- |
| SSH password | libssh | — | Password and keyboard-interactive API support, explicit host-key policy |
| SSH private key | libssh | OpenSSH | Explicit candidate key, no agent/default-identity fallback in native mode |
| RDP | FreeRDP | FreeRDP | NLA-only, domain support in native mode, numeric native result classification |
| OpenVPN | Planned; currently an unavailable scaffold | OpenVPN 2 | Username/password attempts with target enforcement and one connection try |
| VNC | — | TigerVNC-style viewer | One VNC password file per target |

Shared capabilities include IPv4/CIDR/range/wildcard target expansion, target files, optional Nmap discovery, bounded worker concurrency, per-attempt deadlines, campaign cancellation, non-secret candidate references, and owner-only output files.

**Platform status:** the full CLI currently requires POSIX/Linux. Core and native-engine libraries also build on Windows, but a completed Windows-native CLI has not been released. Native OpenVPN and native VNC are not operational. See the [capability and verification matrix](docs/capabilities.md) before interpreting results.

## Requirements

- A C++20 compiler.
- CMake 3.16 or later.
- Optional native dependencies: libssh 0.11.5+ (0.12.2 recommended) and FreeRDP 3.20.1+ (3.34.1 recommended).
- Process-backend clients as needed:

| Module | Default executable | Override |
| --- | --- | --- |
| SSH | `ssh` | `--ssh-client` |
| RDP | `xfreerdp` | `--rdp-client` |
| OpenVPN | `openvpn` | `--openvpn-client` |
| VNC | `vncviewer` | `--vnc-client` |
| Discovery | `nmap` | `--nmap` |

Native dependencies are auto-detected. `CROWBAR_FETCH_FREERDP=ON` fetches pinned FreeRDP 3.34.1 sources when development files are unavailable. Process executables are only needed for the selected process mode. OpenVPN process mode requires root because it may create a tunnel interface.

## Build and test

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

To build the native RDP adapter without installed FreeRDP development files:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCROWBAR_FETCH_FREERDP=ON
cmake --build build -j
ctest --test-dir build --output-on-failure
```

The executable is `build/crowbar`. Install it with `cmake --install build`.

## Quick start

Use Crowbar only within an authorized engagement or a lab you control. These examples use loopback and synthetic credentials.

### Native SSH password attack

```bash
./build/crowbar -b ssh -s 127.0.0.1/32 \
  -U ./lab/usernames.txt -C ./lab/passwords.txt -n 4 -t 10
```

The `ssh` mode selects the native backend automatically. Successful results include a non-secret candidate reference such as `candidate=password#3`, not the password itself.

### SSH private keys

Process backend:

```bash
./build/crowbar -b sshkey -s 127.0.0.1/32 -u lab-user -k ./lab-keys/
```

Native backend with an isolated trust store:

```bash
./build/crowbar -b sshkey --backend native --strict-host-keys \
  --known-hosts ./lab/known_hosts \
  -s 127.0.0.1/32 -u lab-user -k ./lab/id_ed25519
```

A key path may be one private key or a directory. Crowbar recursively finds regular files and skips `.pub` files.

### Native RDP

```bash
./build/crowbar -b rdp --backend native -s 127.0.0.1/32 \
  -U ./lab/usernames.txt -C ./lab/passwords.txt --domain LAB
```

Both RDP backends require Network Level Authentication and deny unverified certificates by default. `--ignore-rdp-cert` is an explicit insecure override for controlled labs.

### OpenVPN process backend

```bash
sudo ./build/crowbar -b openvpn -s 127.0.0.1/32 \
  -u lab-user -c 'lab-password' -m ./lab/client.conf
```

Remove `remote` and nested `config` directives from the supplied profile. Crowbar loads the profile first and then enforces the target, port, noninteractive authentication failure, and one connection try. OpenVPN can alter routing; use an isolated configuration and machine.

### VNC and discovery

```bash
./build/crowbar -b vnckey -s 127.0.0.1/32 -k ./lab/vnc-password
./build/crowbar -b rdp -s 127.0.0.1/32 \
  -u lab-user -c 'lab-password' -d
```

VNC accepts one password file per target. Discovery sends Nmap probes before authentication attempts.

See [Usage](docs/usage.md) for every option and the [capability matrix](docs/capabilities.md) for current backend and verification boundaries.

## Defaults and limits

| Module | Default port |
| --- | ---: |
| OpenVPN | 443 |
| RDP | 3389 |
| SSH | 22 |
| VNC | 5901 |

The default worker count is 5, the default attempt timeout is 15 seconds, and the maximum worker count is 256. Crowbar rejects target expansions above 65,536 addresses and attempt plans above 200,000 jobs. CIDR expansion includes every address, including network and broadcast addresses where applicable.

`SIGINT` cancels active work and returns `130`; `SIGTERM` returns `143`. Execution errors return `1`, and argument/configuration/startup failures return `2`.

## Output and secrets

Crowbar appends attempts to `crowbar.log` and statuses/results to `crowbar.out`. Outputs must be regular files, symbolic links are rejected, and permissions are restricted to owner read/write (`0600`). Passwords are never written to these files. Password-list attempts include non-secret candidate references so successful entries can be identified safely.

The RDP process backend exposes passwords in process arguments; the native backend keeps them in process memory. OpenVPN uses a temporary `0600` credential file and removes it after the attempt, but unlinking is not secure erasure. Outputs still contain targets, usernames, key paths, and successful-result metadata and must be protected.

## Architecture and development

Crowbar's C++20 core expands targets and builds a bounded attempt plan. Workers invoke either native library engines or argument-vector process clients. Native engines return structured outcomes and numeric error codes; process modes use client-specific result classification. See [Architecture](docs/architecture.md), [Native engine architecture](docs/native-architecture.md), [Development](docs/development.md), and [Security and scope](docs/security-and-scope.md).

Cryptographic protocol exchanges are implemented by maintained upstream libraries or clients, not custom Crowbar cryptography. See [Cryptography notes](docs/cryptography-notes.md).
