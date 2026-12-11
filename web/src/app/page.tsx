"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Download,
  FileUp,
  KeyRound,
  Loader2,
  Lock,
  ShieldCheck,
  Trash2,
  Unlock,
  Upload,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  ALGEBRA_LABELS,
  algorithmKind,
  bytesToHex,
  downloadBytes,
  fileToBytes,
  loadQvault,
  type Algorithm,
  type WasmModule,
} from "@/lib/qvault";

interface StoredKey {
  id: string;
  name: string;
  algorithm: Algorithm;
  publicKey: Uint8Array;
  privateKey: Uint8Array;
  fingerprint: string;
}

const ALGEBRA_OPTIONS: Algorithm[] = [
  "ml-kem-768",
  "ml-dsa-65",
  "slh-dsa-sha2-128s",
];

let keyCounter = 0;
function nextKeyId() {
  keyCounter += 1;
  return `key-${Date.now().toString(36)}-${keyCounter}`;
}

export default function Page() {
  const [wasm, setWasm] = useState<WasmModule | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [providerName, setProviderName] = useState<string>("");

  const [keys, setKeys] = useState<StoredKey[]>([]);
  const [keyName, setKeyName] = useState("");
  const [keyAlg, setKeyAlg] = useState<Algorithm>("ml-kem-768");

  const [encryptFile, setEncryptFile] = useState<File | null>(null);
  const [recipientId, setRecipientId] = useState("");
  const [encFilename, setEncFilename] = useState("");
  const [encComment, setEncComment] = useState("");
  const [encChunkSize, setEncChunkSize] = useState("");
  const [signAlg, setSignAlg] = useState<"" | "ml-dsa-65" | "slh-dsa-sha2-128s">("");
  const [signerId, setSignerId] = useState("");

  const [decryptFile, setDecryptFile] = useState<File | null>(null);
  const [decryptKeyId, setDecryptKeyId] = useState("");
  const [decryptResult, setDecryptResult] = useState<{
    plaintext: Uint8Array;
    signatureVerified: boolean;
    filename?: string;
    comment?: string;
    sourceName: string;
  } | null>(null);

  const [signMessage, setSignMessage] = useState("");
  const [signKeyId, setSignKeyId] = useState("");
  const [verifySignatureFile, setVerifySignatureFile] = useState<File | null>(null);
  const [verifyKeyId, setVerifyKeyId] = useState("");
  const [verifyResult, setVerifyResult] = useState<boolean | null>(null);

  const [busy, setBusy] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const encFileRef = useRef<HTMLInputElement>(null);
  const pubImportRef = useRef<HTMLInputElement>(null);
  const pubImportAlgRef = useRef<HTMLSelectElement>(null);

  useEffect(() => {
    loadQvault()
      .then((w) => {
        setWasm(w);
        setProviderName(w.provider_name());
      })
      .catch((e) => setLoadError(String(e)));
  }, []);

  const kemKeys = useMemo(
    () => keys.filter((k) => algorithmKind(k.algorithm) === "kem"),
    [keys]
  );
  const signatureKeys = useMemo(
    () => keys.filter((k) => algorithmKind(k.algorithm) === "signature"),
    [keys]
  );

  const run = useCallback(
    async (label: string, fn: () => Promise<void> | void) => {
      if (!wasm) return;
      setBusy(label);
      setError(null);
      setNotice(null);
      try {
        await fn();
      } catch (e) {
        setError(e instanceof Error ? e.message : String(e));
      } finally {
        setBusy(null);
      }
    },
    [wasm]
  );

  const addKey = useCallback(
    (name: string, algorithm: Algorithm, publicKey: Uint8Array, privateKey: Uint8Array) => {
      if (!wasm) return;
      const fingerprint = bytesToHex(wasm.key_fingerprint(publicKey), 12);
      setKeys((prev) => [
        ...prev,
        { id: nextKeyId(), name, algorithm, publicKey, privateKey, fingerprint },
      ]);
      setNotice(`Generated ${name}`);
    },
    [wasm]
  );

  const handleGenerate = () =>
    run("generate", () => {
      const pair = wasm!.generate_keypair(keyAlg);
      const name = keyName.trim() || `${keyAlg}-${keys.length + 1}`;
      addKey(name, keyAlg, pair.publicKey, pair.privateKey);
      setKeyName("");
    });

  const handleImportPublic = () =>
    run("import-public", async () => {
      const file = pubImportRef.current?.files?.[0];
      if (!file) throw new Error("Choose a public key file first");
      const algorithm = (pubImportAlgRef.current?.value ??
        "ml-kem-768") as Algorithm;
      const bytes = await fileToBytes(file);
      const fingerprint = bytesToHex(wasm!.key_fingerprint(bytes), 12);
      const name = file.name.replace(/\.[^.]+$/, "") || "imported-public";
      // Public-only import: store with an empty private key marker.
      setKeys((prev) => [
        ...prev,
        {
          id: nextKeyId(),
          name,
          algorithm,
          publicKey: bytes,
          privateKey: new Uint8Array(0),
          fingerprint,
        },
      ]);
      setNotice(`Imported public key ${name}`);
      if (pubImportRef.current) pubImportRef.current.value = "";
    });

  const handleEncrypt = () =>
    run("encrypt", async () => {
      if (!encryptFile) throw new Error("Choose a file to encrypt");
      const recipient = keys.find((k) => k.id === recipientId);
      if (!recipient) throw new Error("Choose a recipient key");
      const signer = signerId ? keys.find((k) => k.id === signerId) : undefined;
      if (signAlg && !signer) throw new Error("Choose a signing key");
      if (signAlg && signer && signer.algorithm !== signAlg) {
        throw new Error("Signing key algorithm does not match selected algorithm");
      }
      const plaintext = await fileToBytes(encryptFile);
      const container = wasm!.encrypt_container(
        plaintext,
        recipient.publicKey,
        encFilename.trim() || encryptFile.name,
        encComment,
        encChunkSize ? Number(encChunkSize) : 0,
        signAlg,
        signer?.privateKey ?? new Uint8Array(0),
        signer?.publicKey ?? new Uint8Array(0)
      );
      const outName = encryptFile.name.replace(/\.[^.]*$/, "") + ".qvault";
      downloadBytes(outName, container);
      setNotice(`Encrypted ${encryptFile.name} → ${outName} (${container.length} bytes)`);
    });

  const handleDecrypt = () =>
    run("decrypt", async () => {
      if (!decryptFile) throw new Error("Choose a .qvault file");
      const key = keys.find((k) => k.id === decryptKeyId);
      if (!key) throw new Error("Choose a private key");
      const container = await fileToBytes(decryptFile);
      const result = wasm!.decrypt_container(container, key.privateKey);
      setDecryptResult({ ...result, sourceName: decryptFile.name });
      setNotice(
        `Decrypted ${decryptFile.name} (${result.plaintext.length} bytes)` +
          (result.signatureVerified ? " — signature verified" : "")
      );
    });

  const handleSign = () =>
    run("sign", () => {
      const key = keys.find((k) => k.id === signKeyId);
      if (!key) throw new Error("Choose a signing key");
      const signature = wasm!.sign_message(
        new TextEncoder().encode(signMessage),
        key.privateKey,
        key.algorithm
      );
      downloadBytes("message.sig", signature);
      setNotice(`Signed message (${signature.length} byte signature)`);
    });

  const handleVerify = () =>
    run("verify", async () => {
      if (!verifySignatureFile) throw new Error("Choose a signature file");
      const key = keys.find((k) => k.id === verifyKeyId);
      if (!key) throw new Error("Choose a public key");
      const signature = await fileToBytes(verifySignatureFile);
      const ok = wasm!.verify_message(
        new TextEncoder().encode(signMessage),
        signature,
        key.publicKey,
        key.algorithm
      );
      setVerifyResult(ok);
      setNotice(ok ? "Signature verified" : "Signature INVALID");
    });

  const plaintextPreview = useMemo(() => {
    if (!decryptResult) return null;
    const bytes = decryptResult.plaintext;
    if (bytes.length > 256 * 1024) return null;
    // Heuristic: treat as text if no NUL bytes in the first 8 KiB.
    const probe = bytes.subarray(0, Math.min(bytes.length, 8192));
    if (probe.includes(0)) return null;
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch {
      return null;
    }
  }, [decryptResult]);

  const selectClass =
    "flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-sm shadow-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring";

  return (
    <main className="mx-auto max-w-5xl px-4 py-10">
      <header className="mb-8">
        <div className="flex items-center gap-3">
          <ShieldCheck className="h-8 w-8 text-primary" />
          <div>
            <h1 className="text-2xl font-bold tracking-tight">QVault</h1>
            <p className="text-sm text-muted-foreground">
              Local-first post-quantum file encryption and signatures
            </p>
          </div>
        </div>
        <div className="mt-4 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-4 py-2 text-sm">
          {loadError ? (
            <span className="text-destructive">
              WASM module failed to load: {loadError}. Run{" "}
              <code className="rounded bg-muted px-1">npm run wasm</code> first.
            </span>
          ) : wasm ? (
            <span>
              Provider: <code>{providerName}</code> — all cryptography runs in
              this browser tab. Nothing is uploaded.
            </span>
          ) : (
            <span className="flex items-center gap-2">
              <Loader2 className="h-4 w-4 animate-spin" /> Loading WASM
              cryptography module…
            </span>
          )}
        </div>
      </header>

      {(error || notice) && (
        <div className="mb-6 space-y-2">
          {error && (
            <div className="rounded-lg border border-destructive/50 bg-destructive/10 px-4 py-2 text-sm text-destructive">
              {error}
            </div>
          )}
          {notice && (
            <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-4 py-2 text-sm">
              {notice}
            </div>
          )}
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-2">
        {/* Keys */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <KeyRound className="h-5 w-5" /> Key management
            </CardTitle>
            <CardDescription>
              Keys live only in this tab&apos;s memory. Export private keys only
              if you intend to store them elsewhere — they are never encrypted
              at rest here.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid grid-cols-[1fr_auto] gap-2">
              <div className="space-y-1">
                <Label htmlFor="key-name">Key name (optional)</Label>
                <Input
                  id="key-name"
                  value={keyName}
                  onChange={(e) => setKeyName(e.target.value)}
                  placeholder="my-key"
                />
              </div>
              <div className="space-y-1">
                <Label htmlFor="key-alg">Algorithm</Label>
                <select
                  id="key-alg"
                  className={selectClass}
                  value={keyAlg}
                  onChange={(e) => setKeyAlg(e.target.value as Algorithm)}
                >
                  {ALGEBRA_OPTIONS.map((a) => (
                    <option key={a} value={a}>
                      {ALGEBRA_LABELS[a]}
                    </option>
                  ))}
                </select>
              </div>
            </div>
            <Button onClick={handleGenerate} disabled={!wasm || busy !== null}>
              {busy === "generate" ? (
                <Loader2 className="mr-2 h-4 w-4 animate-spin" />
              ) : (
                <KeyRound className="mr-2 h-4 w-4" />
              )}
              Generate key pair
            </Button>

            <div className="border-t pt-4">
              <p className="mb-2 text-sm font-medium">Import public key</p>
              <div className="flex items-center gap-2">
                <select
                  ref={pubImportAlgRef}
                  className={selectClass}
                  defaultValue="ml-kem-768"
                  aria-label="Public key algorithm"
                >
                  {ALGEBRA_OPTIONS.map((a) => (
                    <option key={a} value={a}>
                      {ALGEBRA_LABELS[a]}
                    </option>
                  ))}
                </select>
                <Input
                  ref={pubImportRef}
                  type="file"
                  className="flex-1"
                  aria-label="Public key file"
                />
                <Button
                  variant="outline"
                  size="icon"
                  onClick={handleImportPublic}
                  disabled={!wasm || busy !== null}
                  title="Import public key"
                >
                  <Upload className="h-4 w-4" />
                </Button>
              </div>
            </div>

            {keys.length > 0 && (
              <ul className="space-y-2 border-t pt-4">
                {keys.map((key) => (
                  <li
                    key={key.id}
                    className="flex items-center justify-between rounded-md border px-3 py-2 text-sm"
                  >
                    <div className="min-w-0">
                      <div className="truncate font-medium">{key.name}</div>
                      <div className="truncate text-xs text-muted-foreground">
                        {ALGEBRA_LABELS[key.algorithm]} · fp {key.fingerprint}
                        …
                      </div>
                    </div>
                    <div className="flex shrink-0 gap-1">
                      <Button
                        variant="ghost"
                        size="icon"
                        title="Download public key"
                        onClick={() =>
                          downloadBytes(
                            `${key.name}.pub`,
                            key.publicKey
                          )
                        }
                      >
                        <Download className="h-4 w-4" />
                      </Button>
                      {key.privateKey.length > 0 && (
                        <Button
                          variant="ghost"
                          size="icon"
                          title="Download private key (unprotected)"
                          onClick={() =>
                            downloadBytes(
                              `${key.name}.key`,
                              key.privateKey
                            )
                          }
                        >
                          <FileUp className="h-4 w-4" />
                        </Button>
                      )}
                      <Button
                        variant="ghost"
                        size="icon"
                        title="Remove key"
                        onClick={() =>
                          setKeys((prev) => prev.filter((k) => k.id !== key.id))
                        }
                      >
                        <Trash2 className="h-4 w-4" />
                      </Button>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>

        {/* Encrypt */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Lock className="h-5 w-5" /> Encrypt file
            </CardTitle>
            <CardDescription>
              Produces a <code>.qvault</code> container encrypted to an ML-KEM-768
              recipient key.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-1">
              <Label htmlFor="enc-file">File</Label>
              <Input
                id="enc-file"
                ref={encFileRef}
                type="file"
                onChange={(e) => setEncryptFile(e.target.files?.[0] ?? null)}
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="enc-recipient">Recipient public key</Label>
              <select
                id="enc-recipient"
                className={selectClass}
                value={recipientId}
                onChange={(e) => setRecipientId(e.target.value)}
              >
                <option value="">— select —</option>
                {kemKeys.map((k) => (
                  <option key={k.id} value={k.id}>
                    {k.name} ({k.fingerprint}…)
                  </option>
                ))}
              </select>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div className="space-y-1">
                <Label htmlFor="enc-name">Filename (optional)</Label>
                <Input
                  id="enc-name"
                  value={encFilename}
                  onChange={(e) => setEncFilename(e.target.value)}
                  placeholder={encryptFile?.name ?? "stored-name"}
                />
              </div>
              <div className="space-y-1">
                <Label htmlFor="enc-chunk">Chunk size (optional)</Label>
                <Input
                  id="enc-chunk"
                  value={encChunkSize}
                  onChange={(e) => setEncChunkSize(e.target.value)}
                  placeholder="default"
                  inputMode="numeric"
                />
              </div>
            </div>
            <div className="space-y-1">
              <Label htmlFor="enc-comment">Comment (optional)</Label>
              <Input
                id="enc-comment"
                value={encComment}
                onChange={(e) => setEncComment(e.target.value)}
              />
            </div>
            <div className="grid grid-cols-2 gap-2 border-t pt-4">
              <div className="space-y-1">
                <Label htmlFor="enc-signalg">Sign with</Label>
                <select
                  id="enc-signalg"
                  className={selectClass}
                  value={signAlg}
                  onChange={(e) =>
                    setSignAlg(e.target.value as typeof signAlg)
                  }
                >
                  <option value="">No signature</option>
                  <option value="ml-dsa-65">ML-DSA-65</option>
                  <option value="slh-dsa-sha2-128s">SLH-DSA-SHA2-128s</option>
                </select>
              </div>
              <div className="space-y-1">
                <Label htmlFor="enc-signer">Signing key</Label>
                <select
                  id="enc-signer"
                  className={selectClass}
                  value={signerId}
                  onChange={(e) => setSignerId(e.target.value)}
                  disabled={!signAlg}
                >
                  <option value="">— select —</option>
                  {signatureKeys
                    .filter((k) => k.algorithm === signAlg)
                    .map((k) => (
                      <option key={k.id} value={k.id}>
                        {k.name}
                      </option>
                    ))}
                </select>
              </div>
            </div>
          </CardContent>
          <CardFooter>
            <Button
              onClick={handleEncrypt}
              disabled={!wasm || busy !== null || !encryptFile}
              className="w-full"
            >
              {busy === "encrypt" ? (
                <Loader2 className="mr-2 h-4 w-4 animate-spin" />
              ) : (
                <Lock className="mr-2 h-4 w-4" />
              )}
              Encrypt &amp; download .qvault
            </Button>
          </CardFooter>
        </Card>

        {/* Decrypt */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Unlock className="h-5 w-5" /> Decrypt file
            </CardTitle>
            <CardDescription>
              Decrypts a <code>.qvault</code> container with an ML-KEM-768
              private key. Signed containers are verified automatically.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-1">
              <Label htmlFor="dec-file">.qvault file</Label>
              <Input
                id="dec-file"
                type="file"
                accept=".qvault"
                onChange={(e) => {
                  setDecryptFile(e.target.files?.[0] ?? null);
                  setDecryptResult(null);
                }}
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="dec-key">Private key</Label>
              <select
                id="dec-key"
                className={selectClass}
                value={decryptKeyId}
                onChange={(e) => setDecryptKeyId(e.target.value)}
              >
                <option value="">— select —</option>
                {kemKeys.map((k) => (
                  <option key={k.id} value={k.id} disabled={k.privateKey.length === 0}>
                    {k.name} ({k.fingerprint}…)
                    {k.privateKey.length === 0 ? " — public only" : ""}
                  </option>
                ))}
              </select>
            </div>
            {decryptResult && (
              <div className="space-y-3 rounded-lg border p-3 text-sm">
                <div className="flex flex-wrap gap-2">
                  {decryptResult.signatureVerified ? (
                    <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 text-xs font-medium text-emerald-500">
                      Signature verified
                    </span>
                  ) : (
                    <span className="rounded-full bg-muted px-2 py-0.5 text-xs text-muted-foreground">
                      Unsigned
                    </span>
                  )}
                  {decryptResult.filename && (
                    <span className="rounded-full bg-muted px-2 py-0.5 text-xs">
                      {decryptResult.filename}
                    </span>
                  )}
                </div>
                {plaintextPreview !== null ? (
                  <pre className="max-h-48 overflow-auto rounded-md bg-muted p-2 text-xs">
                    {plaintextPreview.slice(0, 4000)}
                  </pre>
                ) : null}
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() =>
                    downloadBytes(
                      decryptResult.filename ?? "decrypted.bin",
                      decryptResult.plaintext
                    )
                  }
                >
                  <Download className="mr-2 h-4 w-4" /> Download plaintext (
                  {decryptResult.plaintext.length} bytes)
                </Button>
              </div>
            )}
          </CardContent>
          <CardFooter>
            <Button
              onClick={handleDecrypt}
              disabled={!wasm || busy !== null || !decryptFile}
              className="w-full"
            >
              {busy === "decrypt" ? (
                <Loader2 className="mr-2 h-4 w-4 animate-spin" />
              ) : (
                <Unlock className="mr-2 h-4 w-4" />
              )}
              Decrypt
            </Button>
          </CardFooter>
        </Card>

        {/* Sign & verify */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <FileUp className="h-5 w-5" /> Sign &amp; verify
            </CardTitle>
            <CardDescription>
              Standalone ML-DSA-65 / SLH-DSA-SHA2-128s signatures over a text
              message.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-1">
              <Label htmlFor="sign-msg">Message</Label>
              <textarea
                id="sign-msg"
                className="flex min-h-20 w-full rounded-md border border-input bg-transparent px-3 py-2 text-sm shadow-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                value={signMessage}
                onChange={(e) => setSignMessage(e.target.value)}
                placeholder="Message to sign…"
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div className="space-y-1">
                <Label htmlFor="sign-key">Signing key</Label>
                <select
                  id="sign-key"
                  className={selectClass}
                  value={signKeyId}
                  onChange={(e) => setSignKeyId(e.target.value)}
                >
                  <option value="">— select —</option>
                  {signatureKeys.map((k) => (
                    <option key={k.id} value={k.id}>
                      {k.name} ({k.algorithm})
                    </option>
                  ))}
                </select>
              </div>
              <div className="space-y-1">
                <Label htmlFor="verify-key">Verifying key</Label>
                <select
                  id="verify-key"
                  className={selectClass}
                  value={verifyKeyId}
                  onChange={(e) => setVerifyKeyId(e.target.value)}
                >
                  <option value="">— select —</option>
                  {signatureKeys.map((k) => (
                    <option key={k.id} value={k.id}>
                      {k.name} ({k.algorithm})
                    </option>
                  ))}
                </select>
              </div>
            </div>
            <div className="space-y-1">
              <Label htmlFor="sig-file">Signature file (.sig)</Label>
              <Input
                id="sig-file"
                type="file"
                onChange={(e) => {
                  setVerifySignatureFile(e.target.files?.[0] ?? null);
                  setVerifyResult(null);
                }}
              />
            </div>
            {verifyResult !== null && (
              <div
                className={`rounded-lg border px-3 py-2 text-sm font-medium ${
                  verifyResult
                    ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-500"
                    : "border-destructive/50 bg-destructive/10 text-destructive"
                }`}
              >
                {verifyResult ? "Signature valid" : "Signature invalid"}
              </div>
            )}
          </CardContent>
          <CardFooter className="gap-2">
            <Button
              variant="outline"
              onClick={handleSign}
              disabled={!wasm || busy !== null || !signKeyId || !signMessage}
              className="flex-1"
            >
              {busy === "sign" ? (
                <Loader2 className="mr-2 h-4 w-4 animate-spin" />
              ) : null}
              Sign
            </Button>
            <Button
              onClick={handleVerify}
              disabled={
                !wasm || busy !== null || !verifyKeyId || !verifySignatureFile
              }
              className="flex-1"
            >
              {busy === "verify" ? (
                <Loader2 className="mr-2 h-4 w-4 animate-spin" />
              ) : null}
              Verify
            </Button>
          </CardFooter>
        </Card>
      </div>

      <footer className="mt-10 text-center text-xs text-muted-foreground">
        <p>
          QVault uses NIST-standardized post-quantum algorithms (ML-KEM-768,
          ML-DSA-65, SLH-DSA-SHA2-128s) via a reviewed pure-Rust provider
          compiled to WebAssembly. No plaintext, private keys, or files are
          transmitted — this page makes no network requests after loading.
        </p>
        <p className="mt-1">
          The <code>.qvault</code> and browser key formats are not yet declared
          stable (see docs/qvault-format.md and docs/qvault-key-format.md).
        </p>
      </footer>
    </main>
  );
}
