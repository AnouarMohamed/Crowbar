# Usage

Crowbar is a standalone, full-fledged offensive-security credential attack platform for authorized penetration testing. It submits candidate passwords, keys, and password files through native engines or process backends and reports structured authentication outcomes. See the [capability and verification matrix](capabilities.md) for current coverage. I use it only on systems I own or have explicit permission to assess; for coursework and demonstrations, I use loopback or isolated virtual machines with synthetic credentials.

## Build and launch

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
./build/crowbar --help
```

## General form

```text
crowbar -b MODE (-s TARGET[,TARGET...] | -S TARGET_FILE) [OPTIONS]
```

The mode is required:

- `ssh`: username and password through native libssh.
- `sshkey`: username plus SSH private key file or directory.
- `rdp`: username and password.
- `openvpn`: username, password, and OpenVPN configuration file.
- `vnckey`: one VNC password file.

## Examples

The targets below use loopback. Run them only when the corresponding service is configured locally and the supplied files contain test credentials.

### SSH

```bash
./build/crowbar -b sshkey -s 127.0.0.1/32 -u lab-user -k ./lab/id_ed25519
./build/crowbar -b sshkey -s 127.0.0.1/32 -U ./lab/users.txt -k ./lab/keys/
```

When `-k` is a directory, Crowbar recursively includes regular files other than files whose extension is `.pub`. SSH host-key behavior is `accept-new` by default in both backends. Use `--strict-host-keys` to require a previously trusted host key.

Native SSH examples (the new `ssh` password mode selects the native backend automatically):

```bash
./build/crowbar -b ssh -s 127.0.0.1/32 -u lab-user -C ./lab/passwords.txt
./build/crowbar -b sshkey --backend native --strict-host-keys \
  --known-hosts ./lab/known_hosts -s 127.0.0.1/32 -u lab-user -k ./lab/id_ed25519
```

### RDP

```bash
./build/crowbar -b rdp -s 127.0.0.1/32 -u lab-user -c 'lab-password'
./build/crowbar -b rdp -s 127.0.0.1/32 -U ./lab/users.txt -C ./lab/passwords.txt
```

The default process client is `xfreerdp`. For an installation that names the binary `xfreerdp3`, pass `--rdp-client xfreerdp3`. Both backends force NLA and deny unverified certificates unless `--ignore-rdp-cert` is added. Use `--backend native` for the in-process FreeRDP adapter and optionally `--domain NAME`. The process backend accepts only FreeRDP's explicit authentication-only success message; the native backend uses numeric FreeRDP error codes. Internal errors and access-privilege errors are not treated as valid credentials in either backend.

### OpenVPN

```bash
sudo ./build/crowbar -b openvpn -s 127.0.0.1/32 \
  -u lab-user -c 'lab-password' -m ./lab/client.conf
```

The default port is 443. OpenVPN mode requires root privileges and a configuration without `remote` or nested `config` directives. Crowbar loads the profile first and then enforces the destination and one-connection-try policy. OpenVPN can create a tunnel and affect routing, so use an isolated lab configuration.

### VNC

```bash
./build/crowbar -b vnckey -s 127.0.0.1/32 -k ./lab/vnc-password
```

The VNC client receives a password file and a `host::port` endpoint so the configured port is interpreted as a TCP port by TigerVNC-style clients. Crowbar does not accept a password list or key directory for this mode.

### Target files and Nmap discovery

Target file, one expression per line:

```text
127.0.0.1/32
```

Use it with `-S`:

```bash
./build/crowbar -b rdp -S ./lab/targets.txt \
  -u lab-user -C ./lab/passwords.txt
```

Discovery scans the expanded addresses for the selected service port:

```bash
./build/crowbar -b rdp -s 127.0.0.1/32 \
  -u lab-user -c 'lab-password' -d
```

Crowbar sends targets to Nmap as distinct process arguments. Discovery batches up to 128 target addresses per Nmap process.

## Target expressions

Crowbar accepts IPv4 addresses, CIDR blocks, inclusive ranges, and wildcard octets. Examples:

```text
192.0.2.10
192.0.2.0/28
192.0.2.10-192.0.2.20
192.0.2.*
192.0.*.*
```

The maximum expansion is 65,536 unique IPv4 addresses. CIDR expansion includes all addresses in the block; it does not filter network or broadcast addresses. Use a smaller scope where appropriate.

`-s` accepts comma-separated expressions. `-S` reads expressions from a file. These inputs are mutually exclusive.

## Credential inputs

- `-u` supplies one username; `-U` reads one username per line.
- `-c` supplies one password; `-C` reads one password per line.
- Empty lines in username/password files are ignored.
- RDP and OpenVPN generate a Cartesian product across targets, usernames, and passwords.
- SSH generates target × username × private-key attempts.
- The total plan is limited to 200,000 attempts.

## Options

| Option | Description |
| --- | --- |
| `-b`, `--brute` | Required mode: `openvpn`, `rdp`, `ssh`, `sshkey`, or `vnckey`. |
| `-s`, `--server` | Target expression or comma-separated target expressions. |
| `-S`, `--serverfile` | File of target expressions. |
| `-u`, `--username` | One username. |
| `-U`, `--usernamefile` | File of usernames. |
| `-c`, `--passwd` | One password. |
| `-C`, `--passwdfile` | File of passwords. |
| `-k`, `--keyfile` | SSH key file/directory or VNC password file. |
| `-m`, `--config` | OpenVPN configuration file. |
| `-p`, `--port` | Port override. Defaults: OpenVPN 443, RDP 3389, SSH 22, VNC 5901. |
| `-n`, `--number` | Worker count from 1 to 256; default 5. |
| `-t`, `--timeout` | Client process timeout in seconds from 1 to 3600; default 15. Nmap uses at least 60 seconds per scan batch. |
| `-d`, `--discover` | Run Nmap discovery first. |
| `--backend NAME` | `process` or `native`; default `process`, except `ssh` mode defaults to `native`. Native is currently operational for SSH/RDP only. |
| `--domain NAME` | RDP domain for the native backend. |
| `--strict-host-keys` | Require a previously trusted SSH host key. |
| `--known-hosts FILE` | Use an explicit SSH known-hosts file. |
| `--ignore-rdp-cert` | Ignore the RDP certificate; not recommended outside a controlled lab. |
| `--nmap PATH` | Nmap executable name or path. |
| `--ssh-client PATH` | OpenSSH executable name or path. |
| `--rdp-client PATH` | FreeRDP executable name or path. |
| `--openvpn-client PATH` | OpenVPN executable name or path. |
| `--vnc-client PATH` | VNC viewer executable name or path. |
| `-l`, `--log` | Attempt log; default `crowbar.log`. |
| `-o`, `--output` | Status/results file; default `crowbar.out`. |
| `-v`, `--verbose` | Print progress and failed-attempt summaries. |
| `-q`, `--quiet` | Suppress progress messages; successes and final summary remain visible. |
| `-h`, `--help` | Show help. |
| `--version` | Show version. |

## Exit status and result files

Crowbar returns `0` after a completed run with no execution errors, `1` when one or more jobs could not be executed, and `2` for argument, configuration, discovery, or other startup failures. Authentication rejection alone does not produce an execution-error exit status. Cancellation returns `130` for `SIGINT` or `143` for `SIGTERM`; active clients are terminated and queued work is not started.

Crowbar appends to both files. Outputs must be regular files, symbolic links are rejected, and permissions are restricted to owner read/write (`0600`). The attempt log records mode, target, username where applicable, and key path where applicable. The output file records successes, optional verbose failures, execution errors, and the final summary. Passwords are not included. Password attempts include a non-secret `candidate=password#N` reference so a successful list entry can be identified without logging its value. Protect these files because target names, usernames, key paths, and successful results may still be sensitive.

