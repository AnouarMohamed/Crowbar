# Cryptography notes

This page explains the cryptographic concepts related to Crowbar's authentication modes and distinguishes them from the program's implementation.

## What Crowbar does

Crowbar is an offensive-security credential attack platform used in authorized penetration tests. It supplies candidate passwords or key files through native protocol libraries or external clients and records whether the target accepts them. Crowbar does not implement custom SSH, TLS, OpenVPN, RDP, or VNC cryptography, decrypt captured traffic, or recover plaintext passwords from hashes.

## SSH public-key authentication

In SSH public-key authentication, the client demonstrates possession of a private key with a signature associated with the authentication request and SSH session. The server checks that the public key is authorized for the account and verifies the signature. The private key itself is not sent to the server. See [RFC 4252, Section 7](https://www.rfc-editor.org/rfc/rfc4252.html#section-7).

Crowbar delegates this exchange to native libssh or the OpenSSH process client. It tests only the selected key files and usernames; native mode does not use agents or default identities. A failed result can reflect an invalid key, account policy, host-key policy, connectivity, or another client/server error. Structured native outcomes preserve several of these distinctions, but `AuthenticationRejected` alone does not prove why a server denied access.

## Password authentication and password verifiers

Crowbar's SSH, RDP, and OpenVPN modes submit candidate passwords to remote services through native libraries or process clients. The program does not inspect how those services store passwords. Password storage is a separate server-side design concern: a system can store a salted verifier rather than a reversible password. A password-specific key derivation function can make each offline guess more expensive than a fast general-purpose hash.

Argon2id is a memory-hard password hashing function. [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html) describes its parameters and recommends a unique salt for each password. Parameters should be selected for the application's latency and memory budget. Use a maintained implementation rather than writing a new password hash.

A salt helps prevent identical passwords from producing identical verifier values when unique salts are used. It does not add entropy to a weak password or stop online guessing. A memory-hard verifier raises the cost of offline guessing after verifier data is exposed. Online rate limits, monitoring, and multi-factor authentication address different parts of the threat model.

## Distinguishing concepts

- **Encryption** transforms data so it can be recovered with a decryption key.
- **Hashing** maps input to a fixed-length digest; ordinary cryptographic hashes are not reversible encryption.
- **Password KDFs** use a password, salt, and cost parameters to derive a verifier or key.
- **Digital signatures** let a verifier check a proof made by a private-key holder without revealing the private key.
- **Authentication protocols** combine cryptographic mechanisms with identities, policy, and protocol state.

A successful Crowbar result means that a supplied credential was accepted in that test context. It does not establish the strength of the service's complete cryptographic configuration.

## References

- [RFC 4252: The Secure Shell (SSH) Authentication Protocol](https://www.rfc-editor.org/rfc/rfc4252.html)
- [RFC 9106: Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications](https://www.rfc-editor.org/rfc/rfc9106.html)

