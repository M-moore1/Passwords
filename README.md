# C++ Password Manager

A small command-line password manager written in C++17. It can create an encrypted vault, store credentials, list saved services, retrieve credentials, remove credentials, and generate strong random passwords.

## Security Model

This project follows secure coding practices for a learning-friendly local password manager:

- Vault contents are encrypted with AES-256-GCM through OpenSSL.
- AES-GCM provides confidentiality and authentication, so a wrong master password or modified vault file is rejected.
- The master password is converted into an encryption key with PBKDF2-HMAC-SHA256 using a per-vault random salt and 600,000 iterations.
- Password generation uses OpenSSL's cryptographically secure random number generator.
- Generated passwords avoid modulo bias with rejection sampling.
- Master passwords and stored passwords are read without terminal echo.
- Vault files are saved with owner-only permissions where the platform supports `std::filesystem::permissions`.
- The plaintext vault is only serialized in memory and is never written to disk.

Important limitation: this is a local CLI password manager, not a hardened commercial vault. It does not protect against malware, keyloggers, memory scraping, terminal scrollback, shell history misuse, or someone who already controls your user account.

## Requirements

- A C++17 compiler such as `g++` or `clang++`
- `make`
- OpenSSL development headers and libraries
- `pkg-config` is optional but recommended

On macOS with Homebrew:

```sh
brew install openssl pkg-config
```

On Debian/Ubuntu:

```sh
sudo apt install build-essential libssl-dev pkg-config
```

## Build

```sh
make
```

This creates the `passman` executable.

To clean build output:

```sh
make clean
```

## Quick Start

Create a new encrypted vault:

```sh
./passman init
```

Add a credential and generate a 24-character password for it:

```sh
./passman add github mason --generate 24
```

Add a credential with a password you type manually:

```sh
./passman add email mason@example.com
```

List stored credential labels:

```sh
./passman list
```

Retrieve a credential:

```sh
./passman get github mason
```

Remove a credential:

```sh
./passman remove github mason
```

Generate a password without storing it:

```sh
./passman generate 32
```

Generate a password without symbols:

```sh
./passman generate 20 --no-symbols
```

## Vault Location

By default, the project uses a local vault file named `vault.pmdb`.

You can choose another file with `--vault`:

```sh
./passman init --vault personal.pmdb
./passman add bank mason --vault personal.pmdb --generate 28
./passman list --vault personal.pmdb
```

Vault files are ignored by Git through `.gitignore`.

## Command Reference

```text
passman init [--vault path]
passman add <service> <username> [--vault path] [--generate length]
passman list [--vault path]
passman get <service> <username> [--vault path]
passman remove <service> <username> [--vault path]
passman generate [length] [--no-symbols]
```

## Project Layout

```text
.
├── include/
│   ├── crypto.hpp
│   ├── password_generator.hpp
│   ├── terminal.hpp
│   └── vault.hpp
├── src/
│   ├── crypto.cpp
│   ├── main.cpp
│   ├── password_generator.cpp
│   ├── terminal.cpp
│   └── vault.cpp
├── Makefile
└── README.md
```

## Notes For Future Improvements

- Add clipboard support that clears itself after a short timeout.
- Add import/export with explicit user confirmation.
- Add password strength checks for manually entered passwords.
- Add automated tests around vault serialization and generator options.
- Consider Argon2id through a vetted library if you want stronger password hashing than PBKDF2.
