## Summary

<!-- Describe the change and why it is needed. -->

## Scope

- [ ] Documentation only
- [ ] Tooling / CI
- [ ] Rust workspace
- [ ] Cryptographic provider code
- [ ] File format / container code
- [ ] Key management
- [ ] Signatures
- [ ] API
- [ ] Frontend
- [ ] Other

## Security impact

<!-- Describe security implications, if any. -->

- [ ] No security impact
- [ ] Security-sensitive change requiring independent review
- [ ] File-format change requiring specification review
- [ ] Cryptographic architecture change requiring human approval

## Testing

<!-- List commands run and results. -->

```text
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Documentation

<!-- List documentation updates or explain why none are needed. -->

## Checklist

- [ ] I read `AGENTS.md`, `ARCHITECTURE.md`, and `THREAT_MODEL.md`.
- [ ] I did not implement cryptographic primitives from scratch.
- [ ] I did not weaken tests or suppress warnings without justification.
- [ ] I did not commit secrets, private keys, or sensitive plaintext.
- [ ] I updated documentation where needed.
- [ ] I obtained required human approval for security-sensitive changes.
