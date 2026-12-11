# Security Policy

QVault handles cryptographic operations and sensitive user data. Security issues must be handled privately until a fix is available.

## Reporting a vulnerability

Do not open a public GitHub issue for a suspected vulnerability.

Use GitHub private vulnerability reporting if enabled for this repository, or contact the maintainers through the private channel listed in the project profile.

Please include:

- A clear description of the issue.
- Affected component, version, or commit.
- Reproduction steps or proof of concept.
- Impact assessment, if known.
- Suggested remediation, if known.

## Scope

Security reports may include:

- Cryptographic misuse.
- Authentication or authorization bypasses.
- Private-key or plaintext exposure.
- Container parsing vulnerabilities.
- Dependency or build-system vulnerabilities.
- Secret leakage.
- Denial-of-service or resource-exhaustion issues.

## Supported versions

Until the first stable release, only the latest `main` branch is supported. After release, supported versions will be listed here.

## Security claims

QVault must not claim FIPS validation, independent audit completion, or production security assurance unless the corresponding evidence exists and is publicly documented.

## Developer requirements

- Run formatting, linting, tests, negative tests, and applicable security scans before release.
- Never commit secrets, private keys, plaintext test fixtures containing sensitive data, or credentials.
- Review all cryptographic code independently before merge.
- Update `THREAT_MODEL.md` and relevant specifications when security assumptions change.
