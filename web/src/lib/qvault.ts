/**
 * Typed wrapper around the `qvault-wasm` WebAssembly module.
 *
 * The module is built by `npm run wasm` (or CI) into `public/pkg/` and is
 * loaded lazily on first use. All cryptographic operations execute inside
 * the browser's WebAssembly sandbox — no plaintext or key material is sent
 * to any server.
 */

export type Algorithm = "ml-kem-768" | "ml-dsa-65" | "slh-dsa-sha2-128s";

export interface GeneratedKeyPair {
  algorithm: Algorithm;
  /** Raw public key bytes (ML-KEM encapsulation key or verifying key). */
  publicKey: Uint8Array;
  /** Raw private key bytes. Never leaves this device. */
  privateKey: Uint8Array;
}

export interface DecryptResult {
  plaintext: Uint8Array;
  signatureVerified: boolean;
  filename?: string;
  comment?: string;
}

export interface ContainerInfo {
  formatVersion: number;
  signatureAlgorithm: Algorithm | null;
  chunkSize: number;
  recipientFingerprint: Uint8Array;
}

export interface WasmModule {
  default: (input?: { module_or_path?: string | URL }) => Promise<void>;
  provider_name: () => string;
  generate_keypair: (algorithm: string) => GeneratedKeyPair;
  encrypt_container: (
    plaintext: Uint8Array,
    recipientPublicKey: Uint8Array,
    filename: string,
    comment: string,
    chunkSize: number,
    signAlgorithm: string,
    signPrivateKey: Uint8Array,
    signPublicKey: Uint8Array
  ) => Uint8Array;
  decrypt_container: (
    container: Uint8Array,
    privateKey: Uint8Array
  ) => DecryptResult;
  inspect_container: (container: Uint8Array) => ContainerInfo;
  sign_message: (
    message: Uint8Array,
    privateKey: Uint8Array,
    algorithm: string
  ) => Uint8Array;
  verify_message: (
    message: Uint8Array,
    signature: Uint8Array,
    publicKey: Uint8Array,
    algorithm: string
  ) => boolean;
  key_fingerprint: (publicKey: Uint8Array) => Uint8Array;
}

let wasmPromise: Promise<WasmModule> | null = null;

/** Loads and initializes the QVault WASM module (idempotent). */
export function loadQvault(): Promise<WasmModule> {
  wasmPromise ??= (async () => {
    // The glue is served from /public/pkg; a non-literal specifier keeps
    // TypeScript from resolving it at build time and webpackIgnore keeps
    // Next.js from trying to bundle the generated ESM and its .wasm asset.
    const glueUrl = "/pkg/qvault_wasm.js";
    const wasm = (await import(/* webpackIgnore: true */ glueUrl)) as WasmModule;
    await wasm.default();
    return wasm;
  })();
  return wasmPromise;
}

export const ALGEBRA_LABELS: Record<Algorithm, string> = {
  "ml-kem-768": "ML-KEM-768 (encryption)",
  "ml-dsa-65": "ML-DSA-65 (signatures)",
  "slh-dsa-sha2-128s": "SLH-DSA-SHA2-128s (signatures)",
};

export function algorithmKind(algorithm: Algorithm): "kem" | "signature" {
  return algorithm === "ml-kem-768" ? "kem" : "signature";
}

export function bytesToHex(bytes: Uint8Array, maxBytes = bytes.length): string {
  const slice = bytes.subarray(0, maxBytes);
  return Array.from(slice, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function fingerprintHex(fingerprint: Uint8Array): string {
  return bytesToHex(fingerprint, 12);
}

export function downloadBytes(filename: string, bytes: Uint8Array, mime = "application/octet-stream") {
  const blob = new Blob([bytes.slice().buffer as ArrayBuffer], { type: mime });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

export function downloadText(filename: string, text: string) {
  downloadBytes(filename, new TextEncoder().encode(text), "text/plain");
}

export async function fileToBytes(file: File): Promise<Uint8Array> {
  return new Uint8Array(await file.arrayBuffer());
}
