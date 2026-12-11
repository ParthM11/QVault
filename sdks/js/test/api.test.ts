import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

import { QVault } from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
// Works both from src/test (ts-node style) and dist/test (compiled).
const vectorsPath = [
  join(here, "..", "..", "..", "interop", "vectors", "vectors.json"),
  join(here, "..", "..", "..", "..", "interop", "vectors", "vectors.json"),
].find((p) => {
  try {
    readFileSync(p);
    return true;
  } catch {
    return false;
  }
});

interface Vectors {
  sign_message_hex: string;
  ml_kem_768: { public_key_hex: string; private_key_hex: string };
  ml_dsa_65: {
    public_key_hex: string;
    private_key_hex: string;
    signature_hex: string;
  };
  slh_dsa_sha2_128s: {
    public_key_hex: string;
    private_key_hex: string;
    signature_hex: string;
  };
  container: {
    data_hex: string;
    plaintext_sha384_hex: string;
    expected_filename: string;
    expected_comment: string;
  };
}

const unhex = (hex: string): Uint8Array =>
  Uint8Array.from(Buffer.from(hex, "hex"));

const vectors = vectorsPath
  ? (JSON.parse(readFileSync(vectorsPath, "utf8")) as Vectors)
  : null;

let qv: QVault;

test.before(async () => {
  qv = await QVault.create();
});

test("provider name is the pure-Rust backend", () => {
  assert.match(qv.providerName(), /pure-Rust/);
});

test("keypair generation for all algorithms", () => {
  for (const alg of ["ml-kem-768", "ml-dsa-65", "slh-dsa-sha2-128s"]) {
    const pair = qv.generateKeypair(alg);
    assert.equal(pair.algorithm, alg);
    assert.ok(pair.publicKey.length > 0);
    assert.ok(pair.privateKey.length > 0);
  }
});

test("encrypt/decrypt roundtrip", () => {
  const keys = qv.generateKeypair("ml-kem-768");
  const plaintext = new TextEncoder().encode("js sdk roundtrip".repeat(500));
  const container = qv.encrypt(plaintext, keys.publicKey, {
    filename: "js.bin",
    comment: "node test",
  });
  const out = qv.decrypt(container, keys.privateKey);
  assert.deepEqual(out.plaintext, plaintext);
  assert.equal(out.filename, "js.bin");
  assert.equal(out.signatureVerified, false);
});

test("wrong key is rejected", () => {
  const keys = qv.generateKeypair("ml-kem-768");
  const other = qv.generateKeypair("ml-kem-768");
  const container = qv.encrypt(new Uint8Array([1, 2, 3]), keys.publicKey);
  assert.throws(() => qv.decrypt(container, other.privateKey));
});

test("tampered container is rejected", () => {
  const keys = qv.generateKeypair("ml-kem-768");
  const container = qv.encrypt(new Uint8Array([1, 2, 3]), keys.publicKey);
  container[container.length >> 1] ^= 0x01;
  assert.throws(() => qv.decrypt(container, keys.privateKey));
});

test("sign and verify roundtrip", () => {
  const pair = qv.generateKeypair("ml-dsa-65");
  const signature = qv.sign(new TextEncoder().encode("msg"), pair.privateKey, "ml-dsa-65");
  assert.equal(
    qv.verify(new TextEncoder().encode("msg"), signature, pair.publicKey, "ml-dsa-65"),
    true,
  );
  assert.equal(
    qv.verify(new TextEncoder().encode("other"), signature, pair.publicKey, "ml-dsa-65"),
    false,
  );
});

test("fingerprint is 48 bytes", () => {
  const pair = qv.generateKeypair("ml-kem-768");
  assert.equal(qv.keyFingerprint(pair.publicKey).length, 48);
});

test("interop: verify Rust-produced ML-DSA signature", { skip: !vectors }, () => {
  const v = vectors!;
  const message = unhex(v.sign_message_hex);
  const mlDsa = v.ml_dsa_65;
  assert.equal(
    qv.verify(
      message,
      unhex(mlDsa.signature_hex),
      unhex(mlDsa.public_key_hex),
      "ml-dsa-65",
    ),
    true,
  );
});

test("interop: verify Rust-produced SLH-DSA signature", { skip: !vectors }, () => {
  const v = vectors!;
  const message = unhex(v.sign_message_hex);
  const slh = v.slh_dsa_sha2_128s;
  assert.equal(
    qv.verify(
      message,
      unhex(slh.signature_hex),
      unhex(slh.public_key_hex),
      "slh-dsa-sha2-128s",
    ),
    true,
  );
});

test("interop: decrypt Rust-produced signed container", { skip: !vectors }, () => {
  const v = vectors!;
  const out = qv.decrypt(
    unhex(v.container.data_hex),
    unhex(v.ml_kem_768.private_key_hex),
  );
  assert.equal(
    createHash("sha384").update(out.plaintext).digest("hex"),
    v.container.plaintext_sha384_hex,
  );
  assert.equal(out.filename, v.container.expected_filename);
  assert.equal(out.comment, v.container.expected_comment);
  assert.equal(out.signatureVerified, true);
});
