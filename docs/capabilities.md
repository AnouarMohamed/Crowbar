# Capability and verification matrix

This is the authoritative summary of what Crowbar currently implements and what has actually been verified. “Operational” means the code path is available and returns real protocol results; it does not imply that every server/version has been tested.

## Product identity

Crowbar is an offensive security tool for testing credentials against network services during authorized engagements. Its native SSH and RDP engines operate in process, while process backends provide compatibility and additional protocol coverage. Crowbar does not require Hydra or another cracking framework.

## Backends

| Capability | Backend selection | Status | Verification boundary |
| --- | --- | --- | --- |
| SSH password | `ssh` mode; native by default | Operational with libssh 0.11.5+ | Password rejection exercised against loopback OpenSSH; accepted-password lab coverage still needed |
| SSH private key | `sshkey --backend native` | Operational with libssh 0.11.5+ | Real loopback success, wrong-key rejection, and host-key policy tests |
| SSH private key | `sshkey` / `--backend process` | Operational with OpenSSH | Fake-client CLI tests; real service required for end-to-end validation |
| SSH keyboard-interactive | Native engine API | Implemented | No successful keyboard-interactive server fixture yet; unsupported challenges are classified as interaction required |
| RDP NLA | `rdp --backend native` | Operational with FreeRDP 3.20.1+ | Numeric mapping and loopback connection-refused tests; real NLA success/account policy requires isolated Windows Server |
| RDP NLA | `rdp` / `--backend process` | Operational with FreeRDP | Fake-client success/failure and argument tests; real service required |
| OpenVPN | `openvpn` / `--backend process` | Operational with OpenVPN 2 | No end-to-end OpenVPN test in the default suite; requires root and an isolated profile/server |
| OpenVPN null-TUN | `--backend native` | Unavailable scaffold | Returns `BackendUnavailable`; must not be described as operational |
| VNC password file | `vnckey` / `--backend process` | Operational with a TigerVNC-style viewer | Fake-client success/timeout tests; real viewer/service required |
| Nmap discovery | `-d` | Operational with Nmap | Fake Nmap output and batching tests |
| Windows full CLI | Not currently selectable | Not released | Portable libraries build; the full CLI still uses POSIX process APIs |

## Shared behavior

- Target inputs: IPv4, CIDR, inclusive ranges, wildcard octets, comma-separated expressions, and target files.
- Planning limits: 65,536 unique targets and 200,000 queued attempts.
- Workers: 1–256, default 5.
- Attempt timeout: 1–3600 seconds, default 15.
- Process execution: argument vectors, `/dev/null` stdin, 1 MiB captured output, process-group timeout cleanup.
- Native execution: per-attempt protocol contexts, monotonic deadlines, and library-specific cancellation.
- Cancellation: coordinated `SIGINT`/`SIGTERM`, with statuses `130` and `143`.
- Results: owner-only `0600` regular files, no passwords, and non-secret `candidate=password#N` references.
- Trust: explicit SSH strict/accept-new and known-hosts options; RDP strict, TOFU, pinned, and explicit insecure policies in the native API.

## Test evidence

| Suite | Coverage |
| --- | --- |
| `core_tests` | Portable target parsing, ordering, deduplication, malformed input, overflow rejection, and expansion limits |
| `engine_tests` | Shared validation, cancellation, structured outcomes, and honest operational/scaffold metadata |
| `cli_smoke` | Process argument passing, Nmap parsing, secret redaction, output permissions, symlink rejection, timeouts, execution errors, and signal cleanup using fake local clients |
| `native_ssh_smoke` | Real loopback key authentication, wrong-key/password rejection, accept-new enrollment, strict host verification, unknown-host rejection, and native CLI execution |
| `native_rdp_tests` | Numeric result mapping, certificate-pin validation, and real loopback connection-refused classification |

Builds are also checked with GCC, Clang, ASan/UBSan where available, static analysis, dependency-enabled/disabled configurations, and staged installation.

## Not yet implemented or verified

- Native OpenVPN 3 null-TUN authentication.
- Native VNC.
- Full Windows-native CLI.
- Real Windows Server NLA success and account-policy integration tests.
- Real accepted-password SSH and keyboard-interactive integration tests.
- OpenVPN end-to-end authentication tests.
- Atomic campaign resume, JSONL/CSV reporting, and advanced per-target/per-account throttling.

These items must not be documented as released capabilities merely because their APIs or migration design exist.
