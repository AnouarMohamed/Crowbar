# Crowbar

Crowbar is a network credential brute-force tool for authorized penetration testing. I built it to cover authentication paths that are awkward or missing in general-purpose workflows, and to make those checks repeatable across targets and candidate files. It focuses on OpenVPN authentication and client-driven checks for RDP, SSH private keys, and VNC password files.

I position Crowbar as a specialized companion to tools such as THC Hydra, not a replacement. Hydra's current service list includes RDP, SSH, SSH-key authentication, and VNC, while it does not list OpenVPN. Crowbar's clearest protocol gap is therefore OpenVPN; its other modes provide a different workflow by driving FreeRDP, OpenSSH, and a VNC viewer with target and candidate files. Hydra's module set changes, so comparisons should be checked against the installed version. ([Hydra service list](https://github.com/vanhauser-thc/thc-hydra/blob/master/hydra.1))

Crowbar submits the supplied candidate credentials to a service and observes the client result. It does not implement encryption, recover passwords from hashes, or decrypt network traffic.

## Features

- SSH private-key testing through OpenSSH or native libssh, plus native SSH password authentication.
- Native FreeRDP authentication with NLA and numeric result classification; process backends remain available for compatibility.
- RDP authentication attempts through FreeRDP's authentication-only mode.
- OpenVPN username/password attempts through the OpenVPN client.
- VNC password-file attempts through a VNC viewer.
- IPv4 address, CIDR, inclusive range, wildcard, comma-separated target, and target-file expansion.
- Optional Nmap discovery before authentication attempts.
- Bounded worker concurrency and process timeouts.
- Argument-vector process launches; Crowbar does not build shell command strings.
- Attempt and result files that omit passwords.

## Requirements

- A C++20 compiler.
- CMake 3.16 or later.
- The current CLI requires POSIX/Linux process APIs (`posix_spawn`, `poll`, and process groups). The core and native-engine libraries can also be built without the legacy CLI on Windows.
- Optional for the new native engine APIs: libssh 0.11.5+ (0.12.2 recommended) and FreeRDP 3.20.1+. CMake builds adapters when their dependencies are found. `CROWBAR_FETCH_FREERDP=ON` uses pinned FreeRDP 3.34.1 sources when development files are unavailable. Use `--backend native` to select them for SSH and RDP attempts.
- The external clients for the selected legacy mode:

| Mode | Default client | Option to override |
| --- | --- | --- |
| SSH | `ssh` | `--ssh-client` |
| RDP | `xfreerdp` | `--rdp-client` |
| OpenVPN | `openvpn` | `--openvpn-client` |
| VNC | `vncviewer` | `--vnc-client` |
| Discovery | `nmap` | `--nmap` |

Each client must be available on `PATH` or supplied by its option. Crowbar does not install these programs. OpenVPN mode requires root privileges because the client may create a tunnel interface.

## Build

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

Run the test suite with:

```bash
ctest --test-dir build --output-on-failure
```

The executable is `build/crowbar`. To install it to the configured system prefix:

```bash
cmake --install build
```

## Quick start

Use Crowbar only within an authorized penetration test or a lab you control. These examples use loopback and synthetic credentials; they require the corresponding local service and client.

### SSH key

```bash
./build/crowbar -b sshkey -s 127.0.0.1/32 -u lab-user -k ./lab-keys/
```

The key path may be one private key or a directory. Crowbar recursively finds regular files and skips files with the `.pub` extension.

### RDP

```bash
./build/crowbar -b rdp -s 127.0.0.1/32 -u lab-user -c 'lab-password'
```

RDP requires Network Level Authentication (NLA) and denies unverified certificates by default. `--ignore-rdp-cert` disables certificate verification and should be used only when the lab requires that behavior.

### OpenVPN

```bash
sudo ./build/crowbar -b openvpn -s 127.0.0.1/32 \
  -u lab-user -c 'lab-password' -m ./lab/client.conf
```

Crowbar supplies and enforces the target and port after loading the OpenVPN profile. Remove `remote` and nested `config` directives so no alternate destination or override is hidden in another profile. Each queued attempt permits one OpenVPN connection try.

### VNC

```bash
./build/crowbar -b vnckey -s 127.0.0.1/32 -k ./lab/vnc-password
```

VNC mode accepts one VNC password file, not a directory or a list of passwords.

### Lists and discovery

```bash
./build/crowbar -b rdp -S ./lab/targets.txt \
  -U ./lab/usernames.txt -C ./lab/passwords.txt -n 4 -t 10
```

To discover hosts with the selected mode's port open before testing:

```bash
./build/crowbar -b rdp -s 127.0.0.1/32 \
  -u lab-user -c 'lab-password' -d
```

See [Usage](docs/usage.md) for every option and mode-specific behavior.

## Defaults and limits

| Mode | Default port |
| --- | ---: |
| OpenVPN | 443 |
| RDP | 3389 |
| SSH | 22 |
| VNC | 5901 |

The default worker count is 5, the default client timeout is 15 seconds, and the maximum worker count is 256. Crowbar rejects target expansions above 65,536 addresses and attempt plans above 200,000 jobs. A CIDR expansion includes every address in the block, including network and broadcast addresses where those concepts apply; it does not filter them out.

## Output and secrets

Crowbar appends attempt descriptions to `crowbar.log` and statuses and successful results to `crowbar.out` in the current directory. Both must be regular files rather than symbolic links and are restricted to owner read/write permissions (`0600`). Passwords are not written to these files. The RDP process backend still receives its password as a process argument, which may be visible to other local processes with sufficient permissions; the native backend keeps it in process memory. OpenVPN receives credentials through a temporary file created with mode `0600`; Crowbar removes it when the attempt completes. The operating system or a process crash may affect cleanup.

Treat output files as sensitive because they contain targets, usernames, key paths, and successful results. Use synthetic lab credentials and protect the output directory.

## Architecture and design notes

The C++ code expands and validates target addresses, builds a bounded attempt plan, then uses a fixed-size worker pool with process or native backends. Child processes receive separate arguments and their combined output is captured with a timeout; native engines use structured results and library cancellation APIs. See [Architecture](docs/architecture.md) and [Security and scope](docs/security-and-scope.md).

Crowbar is also developing native libssh, FreeRDP, and OpenVPN 3 engines with structured result classification and Linux/Windows support. The libssh and FreeRDP adapters are operational through the engine API and `--backend native`; OpenVPN remains an explicit scaffold. The process backend remains the default compatibility path. See [Native engine architecture](docs/native-architecture.md) for the migration design and upstream integration constraints.

The cryptography notes explain what Crowbar tests and how SSH signatures and password-verifier KDFs relate to the project. See [Cryptography notes](docs/cryptography-notes.md).

