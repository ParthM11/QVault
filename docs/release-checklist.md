# QVault release checklist

Status of every item required before a public QVault release. Items
marked **[human]** cannot be completed by an agent and require the
project owner.

## Specifications

- [x] `docs/qvault-format.md` reviewed and approved — owner-approved for
      the 0.1.0 release (pre-1.0 stability)
- [x] §16 test-vector suite implemented and passing — golden + negative
      vectors in `interop/format-vectors/`, verified by
      `crates/qvault-vectors/tests/format_vectors.rs` (3 tests, all OSes)
- [x] `docs/qvault-key-format.md` reviewed and approved — owner-approved
      for the 0.1.0 release (pre-1.0 stability)
- [x] `.qkey` test vectors — `interop/key-vectors/` committed and verified
      by `crates/qvault-vectors/tests/key_vectors.rs`

## Security

- [ ] Independent security assessment per `docs/audit-scope.md`
      **[human — external reviewer]**
- [ ] Audit findings remediated or explicitly accepted **[human]**
- [ ] `cargo audit` clean in CI ✅ (0 vulnerabilities)
- [x] `cargo deny` licenses/bans/sources clean in CI
- [ ] Fuzz targets run in CI with maintained corpus ✅ (smoke runs;
      longer campaigns recommended before release) **[agent + human]**
- [ ] No unsupported security claims anywhere in docs/README **[agent]**

## Build and packaging

- [x] Workspace version bumped to `0.1.0`; tag `v0.1.0` and GitHub
      release published 2026-12-11
- [ ] `cargo publish` dry-run for all publishable crates — CI
      `release-prep` job **[agent]**
- [ ] Python wheel built and smoke-tested from the published artifact
      **[agent]**
- [ ] JS SDK packaged (`npm pack` dry-run) **[agent]**
- [ ] Web app production build verified **[agent]** ✅ (`next build` in CI)
- [ ] SBOM generated and attached to release **[agent — CI artifact]**
- [ ] Reproducible-build note: record toolchain versions used for
      release artifacts **[agent]**

## Documentation

- [ ] README accurate and free of AI-development claims ✅
- [ ] All user-facing docs reviewed **[human]**
- [ ] `CHANGELOG.md` release section written **[agent]**
- [ ] `SECURITY.md` contact process confirmed working **[human]**

## Repository hygiene

- [ ] No secrets, keys, or private test vectors committed ✅
- [ ] `.gitignore` covers build outputs, corpora, local keys ✅
- [x] GitHub release `v0.1.0` published 2026-12-11 (release notes
      include the no-audit disclaimer)
- [x] Tag `v0.1.0` created on the green CI commit

## Explicit non-goals for v1

- No FIPS claims (OpenSSL backend is not FIPS-validated)
- No "audited" or "certified" wording until an audit actually exists
- `.qvault`/`.qkey` remain marked draft until specs are signed off
