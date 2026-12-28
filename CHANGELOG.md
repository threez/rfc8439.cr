# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.2.4] - 2026-12-28

### Fixed

- `Crypto::AeadChacha20Poly1305.encrypt`/`.decrypt` computed wrong tags without OpenSSL 3
  (the `Fast` and `Native` Poly1305 backends) unless the sizes of the additional data and
  the plaintext were multiples of 16 bytes. Other implementations rejected such messages.
  Messages encrypted that way with 1.2.0 to 1.2.3 cannot be decrypted any more.
- `Poly1305::Fast#update` and `Poly1305::Native#update` accept fragments of any size, like
  the OpenSSL backend.

## [1.2.3] - 2026-12-27

### Fixed

- The streaming `AeadChacha20Poly1305#update` produced a wrong ciphertext when it
  was called repeatedly with sizes that are not a multiple of 64 bytes (16 byte
  multiples are documented as fine). The tag was valid, so decrypting returned
  garbage without an error.
- `ChaCha20::Native` (and `Neon`) skipped a keystream block after every `encrypt`
  of a multiple of 64 bytes, so consecutive calls were not RFC 8439 compatible.
- `AeadChacha20Poly1305#decrypt` raised for messages without additional data.
- `ChaCha20::Native#encrypt(IO, IO)` did not compile when used.

### Security

- `ChaCha20::OpenSSL` (the default backend) raises when the 32-bit block counter
  overflows, like `ChaCha20::Native` does, instead of reusing the keystream.
- Authentication tags are compared in constant time.

## [1.2.0] - 2026-10-11

### Added

- One-shot `Crypto::AeadChacha20Poly1305.encrypt`/`.decrypt` class methods
  implementing RFC 8439 section 2.8 without the streaming/IO based
  instance interface, for protocols that need a plain
  `encrypt(plaintext, aad) -> {ciphertext, tag}` call per message, such
  as protecting a single TLS 1.3 record (see issue #5).

### Changed

- Bumped the `ameba` dev dependency to `~> 1.7.0` and adjusted the
  `Makefile`/CI to explicitly build it with `shards build ameba`, since
  ameba no longer compiles itself via a `shards install` postinstall
  hook.
- Fixed new ameba 1.7.0 lint violations (`Lint/WhitespaceAroundMacroExpression`,
  `Style/MultilineStringLiteral`) in the spec suite.
- Standardized `.github/workflows/ci.yml` into separate `lint` and `test`
  jobs using `actions/checkout@v4`, a pinned Crystal version, and shards
  caching.
