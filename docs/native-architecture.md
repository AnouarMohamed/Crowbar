# Native engine architecture

## Current status

Crowbar is migrating from process-only authentication drivers to native, library-backed engines. The shared C++20 API is present. The libssh adapter is operational with libssh 0.11.5+, and the FreeRDP adapter is operational with FreeRDP 3.20.1+ (3.34.1 used for the pinned fetched build). They are exercised through the public engine API and can be selected with `--backend native` for SSH and RDP attempts. OpenVPN remains an explicit `BackendState::Scaffold` and returns `Outcome::BackendUnavailable`. SSH has real loopback authentication tests; RDP has numeric classification and loopback transport tests, while real NLA success requires an isolated Windows Server fixture.

The process backend remains the default compatibility path on POSIX; native SSH/RDP are selected explicitly, except `ssh` password mode defaults to native. Portable core/engine libraries can be built on Windows with `CROWBAR_BUILD_LEGACY_CLI=OFF`; this is build portability, not a completed Windows CLI release.

## Design rules

1. Use maintained protocol libraries. Crowbar must not implement SSH, CredSSP/NLA, TLS, or OpenVPN cryptography itself.
2. A result is `Authenticated` only after the protocol confirms completed authentication. Partial authentication, access denial, connection success, and internal client errors are different outcomes.
3. A queued password attempt must not trigger hidden credential retries or session-token reuse. Transport retries require an explicit retry policy and are counted separately.
4. Every attempt has its own protocol context. A context is owned by one worker thread; cancellation uses the library's supported cross-thread operation, followed by `join`.
5. Host-key and certificate policies are deterministic and isolated from ambient user configuration unless explicitly enabled.
6. Results contain candidate references and numeric native error codes, never passwords or unsanitized credential-bearing output.
7. Fetched upstream sources are pinned and system packages must meet reviewed minimum versions. Licenses and third-party notices are reviewed before distribution.

## Shared API

`include/crowbar/engine.hpp` defines the protocol-neutral contract:

- `Attempt`: target, identity, credential kind, secret/key path, candidate reference, and deadline.
- `AttemptResult`: structured outcome, backend ID, sanitized detail, optional native error code, and transport-retry eligibility.
- `IAuthEngine`: validation, cancellation through `std::stop_token`, and one authentication operation.
- `BackendDescriptor`: native/process kind, operational state, and capabilities.

`src/engines/native_engine.hpp` applies common validation and pre-dispatch cancellation to every native engine. `backend_registry()` describes native engines and existing process drivers without pretending that process adapters already implement `IAuthEngine`.

## Upstream engine integrations

| Engine | Upstream baseline | Crowbar adapter responsibilities | License to preserve |
| --- | --- | --- | --- |
| SSH | libssh 0.11.5+; 0.12.2 recommended | Password, explicit private-key, and keyboard-interactive authentication; strict/accept-new host keys; nonblocking deadlines; one fresh session per candidate | LGPL-2.1-or-later with upstream linking exception |
| RDP | FreeRDP 3.34.1 (3.20.1+ required for the reviewed cancellation fix) | NLA-only authentication, domains, deterministic certificate policy, numeric error classification, cross-thread abort | Apache-2.0 |
| OpenVPN | OpenVPN 3 Core, pinned reviewed release | Profile merge/evaluation, strict remote override, credentials, structured events, null TUN, stop/join lifecycle | MPL-2.0 or AGPL-3.0-only with upstream exception; select and document before distribution |

No upstream source is vendored. Dependency resolution prefers CMake packages on Windows and CMake/pkg-config packages on Linux, with pinned FetchContent/submodule builds only where packaging is insufficient. Set `CROWBAR_ENABLE_NATIVE_SSH=OFF` to build without libssh; the SSH factory then returns the unavailable scaffold. Set `CROWBAR_ENABLE_NATIVE_RDP=OFF` for the equivalent RDP behavior. If no FreeRDP development package is available, `CROWBAR_FETCH_FREERDP=ON` fetches the pinned 3.34.1 release and builds only the core libraries without UI, client binaries, channels, or upstream tests.

### SSH: libssh

Use the C API for precise return values. Do not use `ssh_userauth_publickey_auto()`: agent identities, default keys, certificates, and anonymous authentication would make candidate attribution ambiguous.

- Import the selected key explicitly and distinguish local import/passphrase errors from server rejection.
- Verify host keys before sending credentials. Implement accept-new explicitly and serialize updates to the shared known-hosts file.
- Disable ambient client configuration by default.
- Map `SSH_AUTH_PARTIAL` to `AdditionalAuthenticationRequired`, not success.
- Use nonblocking session calls and a monotonic deadline; do not free or disconnect a session concurrently from another thread.

References: [authentication API](https://api.libssh.org/stable/group__libssh__auth.html), [threading](https://api.libssh.org/stable/libssh_tutor_threads.html), [host verification](https://api.libssh.org/stable/libssh_tutor_guided_tour.html).

### RDP: FreeRDP

Use public `freerdp` instance/context APIs and generated settings accessors. Enable NLA while disabling TLS-only, legacy RDP, gateway, smart-card, AAD, and automatic reconnect paths for the credential engine.

- Enable `FreeRDP_AuthenticationOnly` and disable credential prompts.
- Do not use the Boolean return from `freerdp_connect()` as the auth-only verdict; snapshot `freerdp_get_last_error()` and preserve that numeric code.
- Never classify `alert internal error` or another log substring as success.
- Implement strict, trust-on-first-use, pinned-SHA256, and explicitly insecure certificate policies. Serialize shared TOFU writes.
- Cancel with `freerdp_abort_connect_context()` and join before disconnecting or freeing the context.

References: [public API](https://github.com/FreeRDP/FreeRDP/blob/3.34.1/include/freerdp/freerdp.h), [settings](https://github.com/FreeRDP/FreeRDP/blob/3.34.1/include/freerdp/settings.h), [errors](https://github.com/FreeRDP/FreeRDP/blob/3.34.1/include/freerdp/error.h), [sample client](https://github.com/FreeRDP/FreeRDP/blob/3.34.1/client/Sample/tf_freerdp.c).

### OpenVPN: OpenVPN 3 Core

Create a fresh `ClientAPI::OpenVPNClient` subclass per attempt. Merge external profile files, evaluate the profile, and reject unsupported external-PKI, challenge, SSO, or private-key-password flows instead of misreporting them as bad passwords.

- Override the remote through the public remote-override callback so profile fallback servers cannot expand the target scope.
- Disable authentication retries, session-token reuse, DCO, and indefinite connection waits.
- Use upstream's `OPENVPN_FORCE_TUN_NULL` configuration for authentication-only tests. Null TUN discards tunnel packets without creating an adapter, changing routes/DNS, or requiring root; `route-nopull` is not equivalent.
- Classify `CONNECTED`, `AUTH_FAILED`, and interaction-required events structurally, then call `stop()` and join the connection thread.
- Keep the OpenVPN 2 process backend for profiles requiring TAP, static-key mode, scripts/plugins, or other unsupported OpenVPN 3 options.

References: [developer guide](https://openvpn.github.io/openvpn3), [ClientAPI](https://github.com/OpenVPN/openvpn3/blob/master/client/ovpncli.hpp), [null-TUN implementation](https://github.com/OpenVPN/openvpn3/blob/master/openvpn/tun/client/tunnull.hpp), [reference client](https://github.com/OpenVPN/openvpn3/blob/master/test/ovpncli/cli.cpp).

## Migration sequence

1. **Complete:** portable target parser, shared result contract, backend metadata, cross-platform build rules, a loopback-tested libssh adapter, and a pinned FreeRDP adapter with transport/error tests.
2. Complete the remaining native engines one at a time with local negative/positive protocol tests; keep process backends selectable for compatibility.
3. Move campaign scheduling to the shared API: global/per-target/per-account concurrency, exactly-once policy, stop-on-success, cancellation, and lockout safeguards.
4. Add atomic resume state and JSONL/CSV reporting with candidate references and native error codes.
5. Validate Linux and Windows packages, isolated OpenSSH/OpenVPN/Windows Server labs, sanitizers, fuzzing, and dependency/license scanning before describing the platform as production-hardened across those targets.
