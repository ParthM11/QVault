# QVault REST API

`qvault-api` exposes a small set of **public-key-only** operations over
HTTP. It is designed for services that need to inspect containers or
verify signatures without ever touching private keys or plaintext.

## Security boundary

The API **must not** process private keys or plaintext files
server-side. It therefore exposes only:

- container inspection (header/metadata only — the `.qvault` header is
  public by design),
- signature verification (public key + message + signature),
- public-key fingerprinting,
- capability/health endpoints.

There are deliberately **no** endpoints for encryption, decryption, or
key generation. Requests containing fields named `private_key`,
`privateKey`, `private-key`, `privatekey`, `plaintext`, `secret`,
`passphrase`, or `password` (at any nesting level) are rejected with
HTTP 400 before any cryptographic operation runs.

## Running the server

```sh
cargo run -p qvault-api
```

Environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `QVVAULT_API_ADDR` | `127.0.0.1:8080` | Bind address |
| `QVVAULT_API_TOKEN` | *(unset)* | Bearer token required on all requests |

If `QVVAULT_API_TOKEN` is unset, authentication is **disabled** — a
startup warning is printed. Always set it outside local development.

## Authentication

When configured, every request must include:

```
Authorization: Bearer <QVVAULT_API_TOKEN>
```

Tokens are compared in constant time over their SHA-256 digests, so
comparison timing does not leak token content or length.

## Endpoints

All `/v1/*` endpoints accept and return JSON. Binary fields are
base64-encoded. Maximum request body size is 64 MiB.

### `GET /health`

Liveness probe. Always public.

```json
{ "status": "ok" }
```

### `GET /v1/algorithms`

Lists supported algorithms and the intentionally limited operation set.

### `POST /v1/inspect`

Parses a `.qvault` container header without decrypting it.

Request:

```json
{ "container": "<base64 .qvault bytes>" }
```

Response:

```json
{
  "format_version": 1,
  "signature_algorithm": "ml-dsa-65" | null,
  "chunk_size": 1048576,
  "recipient_fingerprint": "<hex sha-384>"
}
```

### `POST /v1/verify`

Verifies a signature over an arbitrary message.

Request:

```json
{
  "algorithm": "ml-dsa-65",
  "message": "<base64>",
  "signature": "<base64>",
  "public_key": "<base64>"
}
```

`algorithm` must be `ml-dsa-65` or `slh-dsa-sha2-128s`. Response:
`{ "valid": true | false }`.

### `POST /v1/fingerprint`

Computes the SHA-384 fingerprint of an encoded public key.

Request: `{ "public_key": "<base64>" }`
Response: `{ "fingerprint": "<hex sha-384>" }`

## Error responses

Errors return `{ "error": "<message>" }` with status:

- `400` — malformed request, invalid base64, unsupported algorithm,
  or forbidden field present
- `401` — missing/invalid bearer token
- `413` — request body exceeds 64 MiB
- `422` — well-formed request that fails cryptographic processing
