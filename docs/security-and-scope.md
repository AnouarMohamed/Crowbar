# Security and scope

Crowbar automates credential brute-force attempts as part of an authorized penetration test. I run it only against systems I own or am explicitly authorized to assess. Coursework and demonstrations should use loopback or isolated virtual machines, synthetic accounts, and a small target/credential set.

## Scope and operational impact

- Confirm authorization for every target before running the tool.
- Keep target expressions narrow. Crowbar rejects expansions above 65,536 addresses and attempt plans above 200,000 jobs, but these limits do not replace careful scoping.
- Account lockout, monitoring alerts, service load, or VPN routing changes may result from testing.
- OpenVPN mode requires root and may establish a tunnel. Use a dedicated lab configuration and machine.
- Nmap discovery sends network probes before authentication attempts.

## Secret handling

Crowbar does not write supplied passwords into its own log or result files. It still needs to give credentials to the external client:

- RDP passes the password as a client argument. On Linux, process arguments may be visible to other local processes with sufficient permissions.
- OpenVPN writes the username and password to a temporary file with owner-only read/write permissions. Crowbar unlinks the file after the client attempt. Unlinking is not secure erasure; filesystem snapshots or process failures may leave recoverable data.
- SSH and VNC receive private-key/password-file paths as arguments. Protect those files and their parent directories.
- Result files contain targets, usernames, key paths, and successful result details. They are appended to the current directory by default. Crowbar rejects symbolic links and non-regular outputs and enforces owner-only `0600` permissions.

Use synthetic credentials, restrict output directory permissions, and remove lab artifacts after testing.

## Authentication and trust behavior

- SSH host keys use `StrictHostKeyChecking=accept-new` by default: an unseen key is recorded, while a changed key is rejected. `--strict-host-keys` requires an already trusted key.
- RDP requires NLA and uses `/cert:deny` by default. `--ignore-rdp-cert` switches to `/cert:ignore` and should be limited to isolated test systems.
- OpenVPN configuration files containing `remote` or nested `config` directives are rejected so the destination supplied to Crowbar remains explicit. Enforced command-line options follow the profile and each job permits one connection try.

## Process and memory safeguards

- External clients are launched with `posix_spawnp` and separate argument vectors; Crowbar does not invoke a shell.
- Child output is captured with a 1 MiB limit.
- Each client process is subject to a timeout. At timeout, Crowbar kills its process group.
- Worker and target counts have explicit upper bounds.
- Worker errors are counted and reported rather than silently swallowed.

## Limitations

Crowbar is a credential brute-force client, not a cryptographic protocol implementation. Success detection for RDP, OpenVPN, and VNC depends partly on client output strings and can vary by client version or locale. RDP password arguments are visible to local process inspection, and OpenVPN temporary-file removal does not guarantee secure erasure. Use controlled systems and interpret results alongside service-side logs.

