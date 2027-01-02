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

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HeaderMetadata {
    pub format_family: String,
    pub architecture: String,
    pub section_or_entry_count: usize,
    pub anomalies: Vec<String>,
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
    pub custom_ioc_matches: Vec<String>,
    pub suspicious_strings_sample: Vec<String>,
    pub header_metadata: HeaderMetadata,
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
        "SUSPICIOUS_INVOKE_EXPRESSION",
        "MEDIUM",
        b"Invoke-Expression",
    ),
    (
        "SUSPICIOUS_CERTUTIL_URLCACHE",
        "HIGH",
        b"certutil -urlcache",
    ),
    ("SUSPICIOUS_MEMORY_ALLOC_API", "MEDIUM", b"VirtualAlloc"),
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

fn read_u16_le(b: &[u8], off: usize) -> Option<u16> {
    let sl = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([sl[0], sl[1]]))
}

fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    let sl = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([sl[0], sl[1], sl[2], sl[3]]))
}

/// Inspect PE/ELF/ZIP headers with strict slice bounds and zero binary execution or archive extraction.
pub fn parse_bounded_header_metadata(data: &[u8], magic: &str) -> HeaderMetadata {
    let mut meta = HeaderMetadata {
        format_family: magic.to_string(),
        architecture: "N/A".to_string(),
        section_or_entry_count: 0,
        anomalies: Vec::new(),
    };
    if magic == "PE_EXECUTABLE" {
        let Some(pe_off_u32) = read_u32_le(data, 0x3C) else {
            meta.anomalies.push("TRUNCATED_DOS_HEADER".to_string());
            return meta;
        };
        let pe_off = usize::try_from(pe_off_u32).unwrap_or(usize::MAX);
        if data.get(pe_off..pe_off.saturating_add(4)) != Some(b"PE\0\0") {
            meta.anomalies
                .push("MALFORMED_OR_ABSENT_PE_SIGNATURE".to_string());
            return meta;
        }
        let Some(machine) = read_u16_le(data, pe_off + 4) else {
            meta.anomalies.push("TRUNCATED_COFF_HEADER".to_string());
            return meta;
        };
        let sections = read_u16_le(data, pe_off + 6).unwrap_or(0) as usize;
        meta.architecture = match machine {
            0x8664 => "x86_64".to_string(),
            0x014c => "x86".to_string(),
            0xaa64 => "ARM64".to_string(),
            _ => format!("UNKNOWN_0x{machine:04X}"),
        };
        meta.section_or_entry_count = sections.min(96);
        if sections > 96 {
            meta.anomalies.push("EXCESSIVE_PE_SECTIONS".to_string());
        }
    } else if magic == "ELF_EXECUTABLE" {
        let Some(class_byte) = data.get(4).copied() else {
            meta.anomalies.push("TRUNCATED_ELF_IDENT".to_string());
            return meta;
        };
        meta.architecture = match class_byte {
            1 => "ELF32".to_string(),
            2 => "ELF64".to_string(),
            _ => "UNKNOWN_ELF_CLASS".to_string(),
        };
        if let Some(shnum) = read_u16_le(data, if class_byte == 2 { 60 } else { 48 }) {
            meta.section_or_entry_count = (shnum as usize).min(256);
        }
    } else if magic == "ZIP_ARCHIVE" {
        let mut off = 0usize;
        let mut entries = 0usize;
        while entries < 64 && off.saturating_add(30) <= data.len() {
            if data.get(off..off + 4) != Some(b"PK\x03\x04") {
                break;
            }
            entries += 1;
            let comp = read_u32_le(data, off + 18).unwrap_or(0) as u64;
            let uncomp = read_u32_le(data, off + 22).unwrap_or(0) as u64;
            let fn_len = read_u16_le(data, off + 26).unwrap_or(0) as usize;
            let ex_len = read_u16_le(data, off + 28).unwrap_or(0) as usize;
            if comp > 0 && uncomp > comp.saturating_mul(100) && uncomp > 10 * 1024 * 1024 {
                meta.anomalies
                    .push("POTENTIAL_ARCHIVE_BOMB_RATIO".to_string());
            }
            let fn_end = off.saturating_add(30).saturating_add(fn_len);
            if let Some(fn_slice) = data.get(off + 30..fn_end) {
                let name = String::from_utf8_lossy(fn_slice);
                if name.contains("..") || name.starts_with('/') || name.starts_with('\\') {
                    meta.anomalies.push("ZIP_ENTRY_PATH_TRAVERSAL".to_string());
                }
            }
            let next_off = fn_end
                .saturating_add(ex_len)
                .saturating_add(usize::try_from(comp).unwrap_or(usize::MAX));
            if next_off <= off {
                break;
            }
            off = next_off;
        }
        meta.section_or_entry_count = entries;
        meta.architecture = "ARCHIVE_CONTAINER".to_string();
    }
    meta
}

fn match_custom_iocs(data: &[u8], iocs: &[String]) -> Vec<String> {
    let valid: Vec<&str> = iocs
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .take(512)
        .collect();
    if valid.is_empty() {
        return Vec::new();
    }
    let Ok(ac) = AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .build(&valid)
    else {
        return Vec::new();
    };
    let mut matched = Vec::new();
    let mut seen = vec![false; valid.len()];
    for m in ac.find_iter(data) {
        let idx = m.pattern().as_usize();
        if !seen[idx] {
            seen[idx] = true;
            matched.push(valid[idx].to_string());
        }
    }
    matched
}

/// Inspect an in-memory forensic artifact safely with optional custom IOC list and zero execution.
pub fn analyze_bytes_with_iocs(
    raw_bytes: &[u8],
    filename: &str,
    max_bytes: usize,
    custom_iocs: &[String],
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
    let magic = identify_magic_type(raw_bytes);
    let header_meta = parse_bounded_header_metadata(raw_bytes, magic);

    Ok(ForensicStaticReport {
        sha256: sha256_hex,
        integrity_algorithm: "SHA-256 (Rust streaming analyzer)".to_string(),
        size_bytes: raw_bytes.len(),
        safe_filename: safe_name,
        magic_type: magic.to_string(),
        shannon_entropy: shannon_entropy_from_counts(&counts, raw_bytes.len()),
        yara_style_matches: scan_patterns(raw_bytes),
        custom_ioc_matches: match_custom_iocs(raw_bytes, custom_iocs),
        suspicious_strings_sample: extract_bounded_strings(raw_bytes),
        header_metadata: header_meta,
        executed: false,
        analyzer_engine: "bsx-forensics-2.1.0".to_string(),
    })
}

/// Inspect an in-memory forensic artifact safely with bounded size and zero execution.
pub fn analyze_bytes(
    raw_bytes: &[u8],
    filename: &str,
    max_bytes: usize,
) -> Result<ForensicStaticReport, ForensicsError> {
    analyze_bytes_with_iocs(raw_bytes, filename, max_bytes, &[])
}

/// Stream-hash any regular file via SHA-256 with symlink rejection and strict size limit (for FIM).
pub fn sha256_file_streaming(path: &Path, max_bytes: usize) -> Result<String, ForensicsError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(ForensicsError::InvalidFilename);
    }
    let file_len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
    if file_len > max_bytes {
        return Err(ForensicsError::SizeLimitExceeded(max_bytes));
    }
    let mut reader = BufReader::with_capacity(STREAM_CHUNK_BYTES, File::open(path)?);
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut hasher = Sha256::new();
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
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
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

    let magic = identify_magic_type(&prefix);
    let mut prefix_hdr = prefix.clone();
    if prefix_hdr.is_empty() && total == 0 {
        prefix_hdr.clear();
    }

    Ok(ForensicStaticReport {
        sha256: sha256_hex,
        integrity_algorithm: "SHA-256 (Rust streaming analyzer)".to_string(),
        size_bytes: total,
        safe_filename: safe_name,
        magic_type: magic.to_string(),
        shannon_entropy: shannon_entropy_from_counts(&counts, total),
        yara_style_matches: Vec::new(),
        custom_ioc_matches: Vec::new(),
        suspicious_strings_sample: Vec::new(),
        header_metadata: parse_bounded_header_metadata(&prefix_hdr, magic),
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

    #[test]
    fn detects_malformed_pe_and_zip_bomb_headers_safely() {
        let trunc_pe =
            analyze_bytes(b"MZ\x90\x00", "tiny.exe", DEFAULT_MAX_EVIDENCE_BYTES).unwrap();
        assert_eq!(trunc_pe.magic_type, "PE_EXECUTABLE");
        assert!(trunc_pe
            .header_metadata
            .anomalies
            .contains(&"TRUNCATED_DOS_HEADER".to_string()));

        // Craft local ZIP header declaring 500 MiB uncompressed vs 10 bytes compressed + traversal entry
        let mut fake_zip = vec![0u8; 42];
        fake_zip[0..4].copy_from_slice(b"PK\x03\x04");
        fake_zip[18..22].copy_from_slice(&10u32.to_le_bytes());
        fake_zip[22..26].copy_from_slice(&(500u32 * 1024 * 1024).to_le_bytes());
        fake_zip[26..28].copy_from_slice(&11u16.to_le_bytes());
        fake_zip[30..41].copy_from_slice(b"../evil.dll");
        let zip_rep = analyze_bytes_with_iocs(
            &fake_zip,
            "bomb.zip",
            DEFAULT_MAX_EVIDENCE_BYTES,
            &["evil.dll".to_string()],
        )
        .unwrap();
        assert!(zip_rep
            .header_metadata
            .anomalies
            .contains(&"POTENTIAL_ARCHIVE_BOMB_RATIO".to_string()));
        assert!(zip_rep
            .header_metadata
            .anomalies
            .contains(&"ZIP_ENTRY_PATH_TRAVERSAL".to_string()));
        assert_eq!(zip_rep.custom_ioc_matches, vec!["evil.dll"]);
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

        #[test]
        fn prop_pe_elf_zip_mutated_headers_never_panic(
            prefix in prop::sample::select(vec![b"MZ\x90\x00".to_vec(), b"\x7fELF".to_vec(), b"PK\x03\x04".to_vec()]),
            tail in proptest::collection::vec(any::<u8>(), 0..512),
        ) {
            let mut blob = prefix;
            blob.extend_from_slice(&tail);
            let res = analyze_bytes(&blob, "mutated_hdr.bin", DEFAULT_MAX_EVIDENCE_BYTES);
            prop_assert!(res.is_ok());
        }
    }
}
