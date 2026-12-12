//! QVault command-line interface library.
//!
//! Commands: `keygen`, `keys`, `encrypt`, `decrypt`, `info`. Key arguments
//! accept either a file path or a key-store name (see `docs/qvault-key-format.md`
//! for protected keys). Passphrases come from `QVAULT_PASSPHRASE` (legacy `QVVAULT_PASSPHRASE` accepted) or an
//! interactive prompt.

use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use qvault_container::{self as container, SignatureRequest};
use qvault_core::algorithm::{Argon2idParams, AsymmetricAlgorithm};
use qvault_core::error::ProviderError;
use qvault_core::key::PrivateKey;
use qvault_keymanager::{self as keymanager, KeyError, KeyStore, StoreError};
use qvault_provider::OpenSslProvider;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "qvault",
    version,
    about = "Quantum-safe file encryption (post-quantum cryptography)",
    long_about = "QVault encrypts files into the .qvault container format using \
                  ML-KEM-768 key encapsulation, AES-256-GCM chunk encryption, \
                  and HKDF-SHA-384 key derivation."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate an asymmetric key pair.
    ///
    /// With `--name`, stores an Argon2id-protected key pair in the key store.
    /// With `--public-out`/`--private-out`, writes raw DER files (the private
    /// key file is UNPROTECTED — handle with care).
    Keygen {
        /// Algorithm: ml-kem-768, ml-dsa-65, or slh-dsa-sha2-128s.
        #[arg(long)]
        algorithm: String,
        /// Store the key pair under this name in the key store.
        #[arg(long)]
        name: Option<String>,
        /// Output path for the public key (SPKI DER, raw mode).
        #[arg(long)]
        public_out: Option<PathBuf>,
        /// Output path for the private key (PKCS#8 DER, UNPROTECTED, raw mode).
        #[arg(long)]
        private_out: Option<PathBuf>,
    },
    /// List keys in the key store.
    Keys,
    /// Encrypt a file into the .qvault format.
    Encrypt {
        /// Input file to encrypt.
        input: PathBuf,
        /// Recipient public key: file path (SPKI DER) or key-store name.
        #[arg(long)]
        recipient_key: String,
        /// Output .qvault path.
        #[arg(long)]
        output: PathBuf,
        /// Chunk size in bytes (65536-16777216, default 1048576).
        #[arg(long)]
        chunk_size: Option<u32>,
        /// Optional comment stored as encrypted metadata.
        #[arg(long)]
        comment: Option<String>,
        /// Signing private key: file path (PKCS#8 DER) or key-store name.
        #[arg(long, requires = "sign_public_key")]
        sign_private_key: Option<String>,
        /// Signing public key: file path (SPKI DER) or key-store name.
        #[arg(long, requires = "sign_private_key")]
        sign_public_key: Option<String>,
        /// Signing algorithm: ml-dsa-65 (default) or slh-dsa-sha2-128s.
        #[arg(long, default_value = "ml-dsa-65")]
        sign_algorithm: String,
    },
    /// Decrypt and verify a .qvault file.
    Decrypt {
        /// Input .qvault file.
        input: PathBuf,
        /// Recipient private key: file path (PKCS#8 DER) or key-store name.
        #[arg(long)]
        private_key: String,
        /// Output plaintext path.
        #[arg(long)]
        output: PathBuf,
    },
    /// Print header information about a .qvault file without decrypting.
    Info {
        /// Input .qvault file.
        input: PathBuf,
    },
}

/// Errors reported by the CLI.
#[derive(Debug)]
pub enum CliError {
    /// Invalid command-line usage.
    Usage(String),
    /// An I/O operation failed.
    Io(std::io::Error),
    /// A provider operation failed.
    Provider(ProviderError),
    /// A container operation failed.
    Container(container::ContainerError),
    /// A key-store operation failed.
    Store(StoreError),
    /// A protected-key operation failed.
    Key(KeyError),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(m) => write!(f, "{m}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Provider(e) => write!(f, "provider error: {e}"),
            Self::Container(e) => write!(f, "container error: {e}"),
            Self::Store(e) => write!(f, "key store error: {e}"),
            Self::Key(e) => write!(f, "key error: {e}"),
        }
    }
}

impl std::error::Error for CliError {}

impl From<std::io::Error> for CliError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<ProviderError> for CliError {
    fn from(e: ProviderError) -> Self {
        Self::Provider(e)
    }
}

impl From<container::ContainerError> for CliError {
    fn from(e: container::ContainerError) -> Self {
        Self::Container(e)
    }
}

impl From<StoreError> for CliError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

impl From<KeyError> for CliError {
    fn from(e: KeyError) -> Self {
        Self::Key(e)
    }
}

fn usage(message: impl Into<String>) -> CliError {
    CliError::Usage(message.into())
}

fn parse_algorithm(name: &str) -> Result<AsymmetricAlgorithm, CliError> {
    match name.to_ascii_lowercase().as_str() {
        "ml-kem-768" => Ok(AsymmetricAlgorithm::MlKem768),
        "ml-dsa-65" => Ok(AsymmetricAlgorithm::MlDsa65),
        "slh-dsa-sha2-128s" => Ok(AsymmetricAlgorithm::SlhDsaSha2_128s),
        other => Err(usage(format!("unknown algorithm: {other}"))),
    }
}

/// Shared context for command handlers.
struct Context<'a> {
    provider: &'a OpenSslProvider,
    store: Option<KeyStore>,
}

/// Reads a passphrase from `QVAULT_PASSPHRASE` (legacy spelling
/// `QVVAULT_PASSPHRASE` is still accepted) or prompts interactively.
fn passphrase(prompt: &str, confirm: bool) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let value = std::env::var("QVAULT_PASSPHRASE").or_else(|_| std::env::var("QVVAULT_PASSPHRASE"));
    if let Ok(value) = value {
        if value.is_empty() {
            return Err(usage("QVAULT_PASSPHRASE is set but empty"));
        }
        return Ok(Zeroizing::new(value.into_bytes()));
    }
    let first = rpassword::prompt_password(prompt).map_err(|e| {
        usage(format!(
            "could not prompt for passphrase ({e}); set QVAULT_PASSPHRASE instead"
        ))
    })?;
    if first.is_empty() {
        return Err(usage("passphrase must not be empty"));
    }
    if confirm {
        let second = rpassword::prompt_password("confirm passphrase: ").map_err(|e| {
            usage(format!(
                "could not prompt for passphrase ({e}); set QVAULT_PASSPHRASE instead"
            ))
        })?;
        if first != second {
            return Err(usage("passphrases do not match"));
        }
    }
    Ok(Zeroizing::new(first.into_bytes()))
}

/// Writes `data` to `path`, creating parent directories if needed.
fn write_file(path: &Path, data: &[u8]) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(path, data)?;
    // Private key material should not be world-readable.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Returns a sibling temporary path used during atomic-ish output writes.
fn temp_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(".part");
    path.with_file_name(name)
}

/// A key argument resolved to either a filesystem path or a store entry.
enum KeyArg {
    File(PathBuf),
    Store(String),
}

/// Resolves a key argument: existing paths win; otherwise try the key store.
fn resolve_key_arg(arg: &str, store: Option<&KeyStore>) -> Result<KeyArg, CliError> {
    let path = Path::new(arg);
    if path.exists() {
        return Ok(KeyArg::File(path.to_path_buf()));
    }
    if let Some(store) = store {
        if store.contains(arg) {
            return Ok(KeyArg::Store(arg.to_owned()));
        }
    }
    Err(usage(format!(
        "key not found: {arg} (expected a file path or a key-store name)"
    )))
}

/// Loads a public key from a file path or store entry.
fn load_public_key(ctx: &Context<'_>, arg: &str) -> Result<qvault_core::key::PublicKey, CliError> {
    match resolve_key_arg(arg, ctx.store.as_ref())? {
        KeyArg::File(path) => {
            let der = fs::read(&path)?;
            // v1 file encryption recipients are always ML-KEM-768.
            Ok(keymanager::import_public_key(
                AsymmetricAlgorithm::MlKem768,
                &der,
            ))
        }
        KeyArg::Store(name) => {
            let store = ctx
                .store
                .as_ref()
                .ok_or_else(|| usage("key store is unavailable"))?;
            store.load_public(&name).map_err(CliError::from)
        }
    }
}

/// Loads a private key from a file path (raw PKCS#8) or store entry
/// (Argon2id-protected `.qkey`, unlocked with a passphrase).
fn load_private_key(
    ctx: &Context<'_>,
    arg: &str,
    expected_algorithm: AsymmetricAlgorithm,
) -> Result<PrivateKey, CliError> {
    match resolve_key_arg(arg, ctx.store.as_ref())? {
        KeyArg::File(path) => {
            let der = fs::read(&path)?;
            Ok(PrivateKey::new_pkcs8(expected_algorithm, der))
        }
        KeyArg::Store(name) => {
            let store = ctx
                .store
                .as_ref()
                .ok_or_else(|| usage("key store is unavailable"))?;
            let (algorithm, protected) = store.load_protected(&name)?;
            if algorithm != expected_algorithm {
                return Err(usage(format!(
                    "key '{name}' is {algorithm}, expected {expected_algorithm}"
                )));
            }
            let pw = passphrase(&format!("passphrase for key '{name}': "), false)?;
            keymanager::unprotect_private_key(ctx.provider, &protected, &pw)
                .map_err(|e| usage(format!("failed to unlock key '{name}': {e}")))
        }
    }
}

fn cmd_keygen(ctx: &Context<'_>, args: &KeygenArgs<'_>) -> Result<(), CliError> {
    let alg = parse_algorithm(args.algorithm)?;
    let pair = keymanager::generate_key_pair(ctx.provider, alg)?;

    if let Some(name) = args.name {
        let store = ctx
            .store
            .as_ref()
            .ok_or_else(|| usage("key store is unavailable (no home directory)"))?;
        if args.public_out.is_some() || args.private_out.is_some() {
            return Err(usage(
                "--name cannot be combined with --public-out/--private-out",
            ));
        }
        let pw = passphrase(&format!("passphrase for new key '{name}': "), true)?;
        let protected = keymanager::protect_private_key(
            ctx.provider,
            &pair.private,
            &pw,
            &Argon2idParams::default(),
        )?;
        store.save(name, &pair, &protected)?;
        println!("generated {alg} key pair '{name}' in key store");
        println!("  store: {}", store.dir().display());
        println!(
            "  fingerprint: {}",
            hex::encode(pair.public.fingerprint(ctx.provider)?)
        );
        return Ok(());
    }

    let (Some(public_out), Some(private_out)) = (args.public_out, args.private_out) else {
        return Err(usage(
            "keygen requires either --name or both --public-out and --private-out",
        ));
    };
    write_file(public_out, keymanager::export_public_key(&pair.public))?;
    write_file(private_out, keymanager::export_private_key(&pair.private))?;
    println!("generated {alg} key pair (UNPROTECTED private key file)");
    println!("  public:  {}", public_out.display());
    println!("  private: {}", private_out.display());
    println!(
        "  fingerprint: {}",
        hex::encode(pair.public.fingerprint(ctx.provider)?)
    );
    Ok(())
}

/// Borrowed keygen arguments to keep `cmd_keygen` under the argument limit.
struct KeygenArgs<'a> {
    algorithm: &'a str,
    name: Option<&'a str>,
    public_out: Option<&'a Path>,
    private_out: Option<&'a Path>,
}

fn cmd_keys(ctx: &Context<'_>) -> Result<(), CliError> {
    let store = ctx
        .store
        .as_ref()
        .ok_or_else(|| usage("key store is unavailable (no home directory)"))?;
    let entries = store.list();
    if entries.is_empty() {
        println!("no keys in {}", store.dir().display());
        return Ok(());
    }
    for entry in entries {
        let alg = entry
            .algorithm
            .map(|a| a.to_string())
            .unwrap_or_else(|| "unknown".to_owned());
        let fp = store
            .load_public(&entry.name)
            .ok()
            .and_then(|k| k.fingerprint(ctx.provider).ok())
            .map(|f| hex::encode(&f[..8]))
            .unwrap_or_else(|| "-".to_owned());
        println!(
            "{:<24} {:<18} {} {}",
            entry.name,
            alg,
            fp,
            if entry.has_public {
                ""
            } else {
                "(missing .pub)"
            }
        );
    }
    Ok(())
}

/// Signing arguments for `encrypt`.
struct SignArgs<'a> {
    private_key: &'a str,
    public_key: &'a str,
    algorithm: &'a str,
}

fn cmd_encrypt(
    ctx: &Context<'_>,
    input: &Path,
    recipient_key: &str,
    output: &Path,
    chunk_size: Option<u32>,
    comment: Option<String>,
    sign: Option<SignArgs<'_>>,
) -> Result<(), CliError> {
    let recipient = load_public_key(ctx, recipient_key)?;

    let plaintext_len = fs::metadata(input)?.len();
    // The input file name becomes encrypted metadata when it is valid UTF-8.
    let filename = input
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_owned);

    let signer = match sign {
        Some(args) => {
            let alg = parse_algorithm(args.algorithm)?;
            if !alg.is_signature() {
                return Err(usage("--sign-algorithm must be a signature algorithm"));
            }
            let private_key = load_private_key(ctx, args.private_key, alg)?;
            let public_key = match resolve_key_arg(args.public_key, ctx.store.as_ref())? {
                KeyArg::File(path) => {
                    let der = fs::read(&path)?;
                    keymanager::import_public_key(alg, &der)
                }
                KeyArg::Store(name) => {
                    let store = ctx
                        .store
                        .as_ref()
                        .ok_or_else(|| usage("key store is unavailable"))?;
                    store.load_public(&name)?
                }
            };
            Some(SignatureRequest {
                algorithm: alg,
                private_key,
                public_key,
            })
        }
        _ => None,
    };

    let options = container::EncryptOptions {
        chunk_size: chunk_size.unwrap_or(container::CHUNK_SIZE_DEFAULT),
        filename,
        comment,
        signer,
    };

    // Write to a temporary sibling and rename on success so a failed
    // encryption never leaves a partial .qvault file at the target path.
    let tmp = temp_path(output);
    let result = (|| -> Result<container::EncryptSummary, CliError> {
        let reader = fs::File::open(input)?;
        let mut writer = BufWriter::new(fs::File::create(&tmp)?);
        let summary = container::encrypt(
            ctx.provider,
            &recipient,
            reader,
            plaintext_len,
            &options,
            &mut writer,
        )?;
        writer.flush()?;
        Ok(summary)
    })();
    match result {
        Ok(summary) => {
            fs::rename(&tmp, output)?;
            println!(
                "encrypted {} bytes into {} chunk(s)",
                summary.plaintext_len, summary.chunk_count
            );
            println!("  output: {}", output.display());
            println!(
                "  recipient fingerprint: {}",
                hex::encode(summary.recipient_fingerprint)
            );
            if let Some(alg) = summary.signature_algorithm {
                println!("  signature: {alg}");
            }
            Ok(())
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

fn cmd_decrypt(
    ctx: &Context<'_>,
    input: &Path,
    private_key: &str,
    output: &Path,
) -> Result<(), CliError> {
    let key = load_private_key(ctx, private_key, AsymmetricAlgorithm::MlKem768)?;

    // Decrypt to a temporary sibling and rename only after the manifest and
    // optional signature have verified.
    let tmp = temp_path(output);
    let result = (|| -> Result<container::DecryptSummary, CliError> {
        let reader = fs::File::open(input)?;
        let mut writer = BufWriter::new(fs::File::create(&tmp)?);
        let summary = container::decrypt(ctx.provider, &key, reader, &mut writer)?;
        writer.flush()?;
        Ok(summary)
    })();
    match result {
        Ok(summary) => {
            fs::rename(&tmp, output)?;
            println!("decrypted {} bytes", summary.plaintext_len);
            println!("  output: {}", output.display());
            if let Some(name) = &summary.filename {
                println!("  filename: {name}");
            }
            if let Some(comment) = &summary.comment {
                println!("  comment: {comment}");
            }
            match summary.signature {
                container::SignatureStatus::Unsigned => println!("  signature: none"),
                container::SignatureStatus::Verified { algorithm } => {
                    println!("  signature: verified ({algorithm})")
                }
            }
            Ok(())
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

fn cmd_info(input: &Path) -> Result<(), CliError> {
    let file = fs::File::open(input)?;
    let mut reader = std::io::BufReader::new(file);
    let info = container::inspect(&mut reader)?;
    println!("format version: {}", info.format_version);
    println!("kem algorithm: ML-KEM-768");
    println!("cipher algorithm: AES-256-GCM");
    println!("kdf algorithm: HKDF-SHA-384");
    match info.signature_algorithm {
        Some(alg) => println!("signature algorithm: {alg}"),
        None => println!("signature algorithm: none"),
    }
    println!("chunk size: {}", info.chunk_size);
    println!("nonce prefix: {}", hex::encode(info.nonce_prefix));
    println!("hkdf salt: {}", hex::encode(info.salt));
    println!(
        "recipient fingerprint: {}",
        hex::encode(info.recipient_fingerprint)
    );
    println!("kem ciphertext length: {}", info.kem_ciphertext_len);
    Ok(())
}

/// Entry point used by tests and embedding; parses `args` (including argv[0]).
pub fn run_with_args<I, T>(args: I) -> Result<(), CliError>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(e) => {
            // clap models --help/--version as pseudo-errors that must print to
            // stdout and exit successfully; real parse errors go to stderr.
            if e.use_stderr() {
                return Err(usage(e.to_string()));
            }
            println!("{e}");
            return Ok(());
        }
    };
    let provider = OpenSslProvider::new();
    let store = KeyStore::open_default().ok();
    let ctx = Context {
        provider: &provider,
        store,
    };
    match &cli.command {
        Command::Keygen {
            algorithm,
            name,
            public_out,
            private_out,
        } => cmd_keygen(
            &ctx,
            &KeygenArgs {
                algorithm,
                name: name.as_deref(),
                public_out: public_out.as_deref(),
                private_out: private_out.as_deref(),
            },
        ),
        Command::Keys => cmd_keys(&ctx),
        Command::Encrypt {
            input,
            recipient_key,
            output,
            chunk_size,
            comment,
            sign_private_key,
            sign_public_key,
            sign_algorithm,
        } => cmd_encrypt(
            &ctx,
            input,
            recipient_key,
            output,
            *chunk_size,
            comment.clone(),
            match (sign_private_key, sign_public_key) {
                (Some(private_key), Some(public_key)) => Some(SignArgs {
                    private_key,
                    public_key,
                    algorithm: sign_algorithm,
                }),
                _ => None,
            },
        ),
        Command::Decrypt {
            input,
            private_key,
            output,
        } => cmd_decrypt(&ctx, input, private_key, output),
        Command::Info { input } => cmd_info(input),
    }
}

/// Runs the CLI with process arguments.
pub fn run() -> Result<(), CliError> {
    run_with_args(std::env::args_os())
}

/// Maps a CLI result to a process exit code.
pub fn exit_code(result: Result<(), CliError>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
