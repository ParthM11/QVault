# Contributing to QVault

Thank you for contributing. QVault is a security-sensitive project; contributions must prioritize correctness, reviewability, and documented security boundaries.

## Prerequisites

- Rust stable toolchain.
- `rustfmt` and `clippy` components.
- Git.
- Docker, when working on containerized services.
- Node.js, when working on the future web application.
- Visual Studio C++ build tools on Windows when using the MSVC Rust toolchain.
- On Windows machines with Application Control / Device Guard policies, locally compiled executables (including Cargo build scripts and test binaries) may be blocked. In that case rely on CI or an unmanaged environment for `cargo test`.

## Development setup

```bash
git clone https://github.com/ParthM11/QVault.git
cd qvault
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The public repository is `https://github.com/ParthM11/QVault`.

## Branching

- Create a focused branch for each change.
- Keep cryptographic modules on separate branches when work is independent.
- Do not mix unrelated refactors with security-sensitive changes.

Suggested branch prefixes:

- `feat/`
- `fix/`
- `docs/`
- `security/`
- `research/`

## Pull requests

Every pull request should include:

- A clear summary.
- Motivation and scope.
- Security impact, if any.
- Test evidence.
- Documentation updates.
- Known limitations or follow-up work.

Security-sensitive changes require independent review and human approval before merge.

## Coding standards

- Follow existing Rust formatting and lint rules.
- Avoid unnecessary dependencies.
- Prefer reviewed, maintained cryptographic provider APIs.
- Do not implement cryptographic primitives from scratch.
- Do not suppress warnings without documented justification.
- Do not weaken tests to make CI pass.
- Keep error handling explicit and avoid leaking secrets in errors or logs.

## Testing expectations

Where applicable, include:

- Unit tests.
- Integration tests.
- Negative tests for malformed input.
- Interoperability tests.
- Fuzzing coverage for parsers.
- Test vectors from authoritative sources.

## Documentation expectations

Update documentation when changing:

- Architecture.
- File format.
- Cryptographic providers.
- CLI or API behavior.
- Security assumptions.
- Release or support policy.

## License

By contributing, you agree that your contributions are licensed under the Apache License 2.0 unless explicitly stated otherwise.
