# Security and scope

Crowbar is an offensive-security credential attack platform for authorized penetration testing. Run it only against systems you own or are explicitly authorized to assess. Coursework and demonstrations should use loopback or isolated virtual machines, synthetic accounts, and small target/credential sets.

## Scope and operational impact

- Confirm authorization for every target and keep target expressions narrow. The 65,536-target and 200,000-attempt limits do not replace scoping.
- Authentication attempts can cause account lockout, monitoring alerts, service load, and service-side logs.
- Nmap discovery sends network probes before authentication attempts.
- OpenVPN process mode requires root, may create a tunnel, and may change routing. Use a dedicated configuration and isolated machine.
- Cancellation stops active work and prevents queued jobs from starting; it does not undo authentication attempts already completed.

## Secret handling

Crowbar never writes supplied passwords to its own log or result files. Password-list results use non-secret candidate references such as `candidate=password#3` for attribution.

- Native SSH and RDP credentials remain in process memory and are passed to their respective libraries. They are not exposed through client command-line arguments.
- The RDP process backend passes passwords as client arguments, which may be visible to local processes with sufficient permissions.
- OpenVPN writes credentials to a temporary `0600` file and unlinks it after the attempt. Unlinking is not secure erasure; snapshots, crashes, or abnormal termination may leave recoverable data.
- SSH and VNC receive private-key/password-file paths. Protect those files and their parent directories.
- Outputs contain targets, usernames, key paths, candidate references, and successful-result metadata. They are regular files with enforced `0600` permissions; symbolic links are rejected.

Use synthetic credentials, restrict output directories, and remove lab artifacts after testing.

## Authentication and trust behavior

- Both SSH backends use accept-new by default: unseen host keys are recorded and changed keys are rejected. `--strict-host-keys` requires an already trusted key, and `--known-hosts` selects an explicit trust store.
- Native SSH imports only the selected key and does not fall back to agents or default identities.
- Both RDP backends require NLA and deny unverified certificates by default. `--ignore-rdp-cert` is an explicit insecure override for controlled labs.
- The native RDP API additionally supports TOFU and pinned-SHA256 certificate policies. Shared TOFU writes are serialized.
- OpenVPN profiles containing `remote` or nested `config` directives are rejected. Crowbar loads the profile first and then enforces the target and one connection try.

## Process and memory safeguards

- Process clients use argument vectors rather than a shell and receive `/dev/null` as stdin.
- Child output is capped at 1 MiB and process groups are terminated on timeout or cancellation.
- Native attempts use fresh contexts, bounded waits, and supported cancellation APIs followed by thread cleanup.
- Worker, target, and attempt counts have explicit upper bounds.
- Execution errors and cancellations are reported separately rather than silently discarded.

## Limitations

Crowbar relies on maintained upstream libraries and process clients for cryptographic protocol exchanges; it does not implement custom SSH, TLS, CredSSP/NLA, OpenVPN, RDP, or VNC cryptography. Native OpenVPN and native VNC are not operational, and the full Windows CLI is not released. Process output classification can vary by client version or locale. Real Windows Server NLA success, accepted-password SSH, keyboard-interactive, and OpenVPN end-to-end coverage still require isolated fixtures. Interpret findings alongside service-side logs and the [capability matrix](capabilities.md).
