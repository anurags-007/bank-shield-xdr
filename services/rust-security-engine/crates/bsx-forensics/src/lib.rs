#![forbid(unsafe_code)]
//! Memory-Safe Forensic Static Analyzer (`bsx-forensics`).
//!
//! Performs streaming SHA-256 hashing, magic-byte file-type identification,
//! Shannon entropy calculation, bounded printable string extraction, and
//! Aho-Corasick signature scanning without executing uploaded artifacts.
//!
//! Note: Memory-safe Rust is NOT an OS sandbox; this module performs bounded
//! static byte/header inspection only and never executes binaries or extracts
//! untrusted archives.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use aho_corasick::AhoCorasickBuilder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const DEFAULT_MAX_EVIDENCE_BYTES: usize = 5 * 1024 * 1024; // 5 MiB
const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const MAX_EXTRACTED_STRINGS: usize = 64;
const MAX_STRING_LEN: usize = 128;

#[derive(Debug, Error)]
pub enum ForensicsError {
    #[error("Evidence exceeds maximum allowed size ({0} bytes)")]
    SizeLimitExceeded(usize),
    #[error("Invalid or unsafe evidence filename")]
    InvalidFilename,
    #[error("I/O error reading evidence: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureMatch {
    pub rule: String,
    pub severity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForensicStaticReport {
    pub sha256: String,
    pub integrity_algorithm: String,
    pub size_bytes: usize,
    pub safe_filename: String,
    pub magic_type: String,
    pub shannon_entropy: f64,
    pub yara_style_matches: Vec<SignatureMatch>,
    pub suspicious_strings_sample: Vec<String>,
    pub executed: bool,
    pub analyzer_engine: String,
}

const SAFE_PATTERNS: &[(&str, &str, &[u8])] = &[
    (
        "BENIGN_EICAR_TEST_MARKER",
        "LOW",
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR",
    ),
    (
        "SUSPICIOUS_POWERSHELL_ENCODED_SYNTH",
        "MEDIUM",
        b"-EncodedCommand",
    ),
    (
        "POTENTIAL_CREDENTIAL_DUMP_REF_SYNTH",
        "HIGH",
        b"lsass_sim_dump",
    ),
    (
        "SYNTHETIC_RANSOM_NOTE_MARKER",
        "CRITICAL",
        b"BANKSHIELD_SIM_RANSOM_TEST",
    ),
];

pub fn sanitize_filename(filename: &str) -> Result<String, ForensicsError> {
    let trimmed = filename.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
    {
        return Err(ForensicsError::InvalidFilename);
    }
    let clean: String = trimmed
        .chars()
        .map(|c| if c.is_ascii_control() { '_' } else { c })
        .take(120)
        .collect();
    if clean.is_empty() {
        return Err(ForensicsError::InvalidFilename);
    }
    Ok(clean)
}

pub fn identify_magic_type(prefix: &[u8]) -> &'static str {
    if prefix.starts_with(b"MZ") {
        "PE_EXECUTABLE"
    } else if prefix.starts_with(b"\x7fELF") {
        "ELF_EXECUTABLE"
    } else if prefix.starts_with(b"%PDF-") {
        "PDF_DOCUMENT"
    } else if prefix.starts_with(b"PK\x03\x04") {
        "ZIP_ARCHIVE"
    } else if prefix.starts_with(b"\x1f\x8b") {
        "GZIP_ARCHIVE"
    } else if prefix.starts_with(b"\x89PNG\r\n\x1a\n") {
        "PNG_IMAGE"
    } else if prefix
        .iter()
        .all(|&b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7e).contains(&b))
    {
        "ASCII_TEXT"
    } else {
        "BINARY_BLOB"
    }
}

pub fn shannon_entropy_from_counts(counts: &[u64; 256], total: usize) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let total_f = total as f64;
    let mut entropy = 0.0;
    for &c in counts {
        if c > 0 {
            let p = (c as f64) / total_f;
            entropy -= p * p.log2();
        }
    }
    (entropy * 10000.0).round() / 10000.0
}

fn scan_patterns(data: &[u8]) -> Vec<SignatureMatch> {
    let patterns: Vec<&[u8]> = SAFE_PATTERNS.iter().map(|(_, _, p)| *p).collect();
    let Ok(ac) = AhoCorasickBuilder::new().build(&patterns) else {
        return Vec::new();
    };
    let mut seen = [false; SAFE_PATTERNS.len()];
    let mut out = Vec::new();
    for m in ac.find_iter(data) {
        let idx = m.pattern().as_usize();
        if !seen[idx] {
            seen[idx] = true;
            out.push(SignatureMatch {
                rule: SAFE_PATTERNS[idx].0.to_string(),
                severity: SAFE_PATTERNS[idx].1.to_string(),
            });
        }
    }
    out
}

fn extract_bounded_strings(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = Vec::with_capacity(64);
    for &b in data.iter().take(256 * 1024) {
        if (0x20..=0x7e).contains(&b) {
            if cur.len() < MAX_STRING_LEN {
                cur.push(b);
            }
        } else {
            if cur.len() >= 6 {
                if let Ok(s) = String::from_utf8(cur.clone()) {
                    out.push(s);
                    if out.len() >= MAX_EXTRACTED_STRINGS {
                        return out;
                    }
                }
            }
            cur.clear();
        }
    }
    if cur.len() >= 6 && out.len() < MAX_EXTRACTED_STRINGS {
        if let Ok(s) = String::from_utf8(cur) {
            out.push(s);
        }
    }
    out
}

/// Inspect an in-memory forensic artifact safely with bounded size and zero execution.
pub fn analyze_bytes(
    raw_bytes: &[u8],
    filename: &str,
    max_bytes: usize,
) -> Result<ForensicStaticReport, ForensicsError> {
    if raw_bytes.len() > max_bytes {
        return Err(ForensicsError::SizeLimitExceeded(max_bytes));
    }
    let safe_name = sanitize_filename(filename)?;
    let mut hasher = Sha256::new();
    let mut counts = [0u64; 256];
    for chunk in raw_bytes.chunks(STREAM_CHUNK_BYTES) {
        hasher.update(chunk);
        for &b in chunk {
            counts[b as usize] += 1;
        }
    }
    let digest = hasher.finalize();
    let mut sha256_hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut sha256_hex, "{b:02x}");
    }

    Ok(ForensicStaticReport {
        sha256: sha256_hex,
        integrity_algorithm: "SHA-256 (Rust streaming analyzer)".to_string(),
        size_bytes: raw_bytes.len(),
        safe_filename: safe_name,
        magic_type: identify_magic_type(raw_bytes).to_string(),
        shannon_entropy: shannon_entropy_from_counts(&counts, raw_bytes.len()),
        yara_style_matches: scan_patterns(raw_bytes),
        suspicious_strings_sample: extract_bounded_strings(raw_bytes),
        executed: false,
        analyzer_engine: "bsx-forensics-2.1.0".to_string(),
    })
}

/// Stream a file from disk in 64 KiB chunks for SHA-256, entropy, and magic-byte analysis.
pub fn analyze_file_streaming(
    path: &Path,
    max_bytes: usize,
) -> Result<ForensicStaticReport, ForensicsError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(ForensicsError::InvalidFilename);
    }
    let file_len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
    if file_len > max_bytes {
        return Err(ForensicsError::SizeLimitExceeded(max_bytes));
    }
    let safe_name = sanitize_filename(
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("evidence.bin"),
    )?;

    let mut reader = BufReader::with_capacity(STREAM_CHUNK_BYTES, File::open(path)?);
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut hasher = Sha256::new();
    let mut counts = [0u64; 256];
    let mut prefix = Vec::with_capacity(64);
    let mut total = 0usize;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n);
        if total > max_bytes {
            return Err(ForensicsError::SizeLimitExceeded(max_bytes));
        }
        let slice = &buf[..n];
        if prefix.len() < 64 {
            let take = (64 - prefix.len()).min(n);
            prefix.extend_from_slice(&slice[..take]);
        }
        hasher.update(slice);
        for &b in slice {
            counts[b as usize] += 1;
        }
    }

    let digest = hasher.finalize();
    let mut sha256_hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut sha256_hex, "{b:02x}");
    }

    Ok(ForensicStaticReport {
        sha256: sha256_hex,
        integrity_algorithm: "SHA-256 (Rust streaming analyzer)".to_string(),
        size_bytes: total,
        safe_filename: safe_name,
        magic_type: identify_magic_type(&prefix).to_string(),
        shannon_entropy: shannon_entropy_from_counts(&counts, total),
        yara_style_matches: Vec::new(),
        suspicious_strings_sample: Vec::new(),
        executed: false,
        analyzer_engine: "bsx-forensics-2.1.0".to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn detects_synthetic_markers_and_rejects_traversal() {
        let rep = analyze_bytes(
            b"MZ\x90\x00 test BANKSHIELD_SIM_RANSOM_TEST payload",
            "sample.exe",
            DEFAULT_MAX_EVIDENCE_BYTES,
        )
        .unwrap();
        assert_eq!(rep.magic_type, "PE_EXECUTABLE");
        assert!(!rep.executed);
        assert_eq!(rep.yara_style_matches.len(), 1);
        assert!(sanitize_filename("../evil").is_err());
    }

    proptest! {
        #[test]
        fn prop_analyze_bytes_never_panics(data in proptest::collection::vec(any::<u8>(), 0..4096)) {
            let res = analyze_bytes(&data, "fuzz_sample.bin", DEFAULT_MAX_EVIDENCE_BYTES);
            prop_assert!(res.is_ok());
            let r = res.unwrap();
            prop_assert_eq!(r.sha256.len(), 64);
            prop_assert!(!r.executed);
        }
    }
}
