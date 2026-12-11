//! Fuzz target: `.qvault` header/metadata parsing via `inspect`.
//!
//! `inspect` parses the plaintext header, encrypted-metadata framing, and
//! walks chunk-record headers without decrypting payloads. Arbitrary bytes
//! must never panic; malformed input must return `Err`.

#![no_main]

use libfuzzer_sys::fuzz_target;
use qvault_container::inspect;
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    let mut cursor = Cursor::new(data);
    let _ = inspect(&mut cursor);
});
