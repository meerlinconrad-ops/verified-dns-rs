//! # `verified-dns-rs`
//!
//! Zero-dependency, `#![forbid(unsafe_code)]` RFC 1035 DNS wire-format parser
//! mirroring the formally verified Lean 4 specification in `src/VerifiedDns.lean`.
//!
//! ## Eliminated CVEs / CWEs
//! - **CWE-835 (Compression Pointer Infinite Loop)**: Enforces both a strict
//!   backward-pointer invariant (`target < offset`) and bounded fuel (`pkt.len() + 1`).
//! - **CWE-125 (Out-of-Bounds Read)**: Explicit checked indexing on every header,
//!   pointer, and label read.
//! - **CWE-120 / RFC 1035 §2.3.4**: Enforces label length `<= 63` bytes and total
//!   wire domain name length `<= 255` bytes.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Maximum RFC 1035 label length in bytes (§2.3.4).
pub const MAX_LABEL_LEN: usize = 63;

/// Maximum RFC 1035 wire-format domain name length in bytes (§2.3.4).
pub const MAX_NAME_LEN: usize = 255;

/// Fixed RFC 1035 DNS header length in bytes (§4.1.1).
pub const HEADER_LEN: usize = 12;

/// Structured DNS parse errors mirroring Lean 4's `VerifiedDns.ParseError`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Packet is shorter than the 12-byte RFC 1035 header.
    TruncatedHeader,
    /// Offset, pointer, or label extends beyond packet bounds (CWE-125).
    OutOfBounds,
    /// Label length byte > 63 or uses reserved bits `0x40` / `0x80`.
    InvalidLabelLength,
    /// Forward/self compression pointer or hop-limit exhaustion (CWE-835).
    CompressionLoop,
    /// Total wire-format domain name exceeds 255 bytes (RFC 1035 §2.3.4).
    NameTooLong,
}

/// Parsed 12-byte RFC 1035 DNS header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsHeader {
    /// Transaction identifier.
    pub id: u16,
    /// Header flags bitfield.
    pub flags: u16,
    /// Number of entries in the question section.
    pub qd_count: u16,
    /// Number of resource records in the answer section.
    pub an_count: u16,
    /// Number of name server records in the authority section.
    pub ns_count: u16,
    /// Number of resource records in the additional section.
    pub ar_count: u16,
}

/// Parsed DNS question entry (QNAME, QTYPE, QCLASS).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    /// Sequence of raw domain labels (each guaranteed `<= 63` bytes).
    pub labels: Vec<Vec<u8>>,
    /// Query type (e.g. `1` = A, `28` = AAAA, `16` = TXT).
    pub qtype: u16,
    /// Query class (e.g. `1` = IN).
    pub qclass: u16,
}

impl DnsQuestion {
    /// Renders the domain name in standard dot-separated ASCII lossy form.
    pub fn domain_string(&self) -> String {
        if self.labels.is_empty() {
            return ".".to_string();
        }
        self.labels
            .iter()
            .map(|l| String::from_utf8_lossy(l))
            .collect::<Vec<_>>()
            .join(".")
    }
}

fn read_u16_be(pkt: &[u8], off: usize) -> Result<u16, ParseError> {
    let hi = *pkt.get(off).ok_or(ParseError::OutOfBounds)?;
    let lo = *pkt.get(off + 1).ok_or(ParseError::OutOfBounds)?;
    Ok(u16::from_be_bytes([hi, lo]))
}

/// Parses a 12-byte RFC 1035 DNS header (`VerifiedDns.parseHeader`).
pub fn parse_header(pkt: &[u8]) -> Result<DnsHeader, ParseError> {
    if pkt.len() < HEADER_LEN {
        return Err(ParseError::TruncatedHeader);
    }
    Ok(DnsHeader {
        id: read_u16_be(pkt, 0)?,
        flags: read_u16_be(pkt, 2)?,
        qd_count: read_u16_be(pkt, 4)?,
        an_count: read_u16_be(pkt, 6)?,
        ns_count: read_u16_be(pkt, 8)?,
        ar_count: read_u16_be(pkt, 10)?,
    })
}

/// Parses an RFC 1035 domain name starting at `offset`, following backward
/// compression pointers with provable termination (`VerifiedDns.parseName`).
///
/// Returns `(labels, next_offset)` where `next_offset` is the wire offset
/// immediately after the top-level name.
pub fn parse_name(pkt: &[u8], start_offset: usize) -> Result<(Vec<Vec<u8>>, usize), ParseError> {
    let mut offset = start_offset;
    let mut fuel = pkt.len().saturating_add(1);
    let mut acc_len: usize = 0;
    let mut jumped = false;
    let mut return_offset: usize = 0;
    let mut labels: Vec<Vec<u8>> = Vec::new();

    loop {
        if fuel == 0 {
            return Err(ParseError::CompressionLoop);
        }
        fuel -= 1;

        let tag = *pkt.get(offset).ok_or(ParseError::OutOfBounds)? as usize;

        if tag == 0 {
            if acc_len + 1 > MAX_NAME_LEN {
                return Err(ParseError::NameTooLong);
            }
            let next_off = if jumped { return_offset } else { offset + 1 };
            return Ok((labels, next_off));
        }

        if (tag & 0xC0) == 0xC0 {
            let lo = *pkt.get(offset + 1).ok_or(ParseError::OutOfBounds)? as usize;
            let target = ((tag & 0x3F) << 8) | lo;
            if target >= offset {
                return Err(ParseError::CompressionLoop);
            }
            if !jumped {
                return_offset = offset + 2;
                jumped = true;
            }
            offset = target;
            continue;
        }

        if tag > MAX_LABEL_LEN {
            return Err(ParseError::InvalidLabelLength);
        }

        let end = offset
            .checked_add(1)
            .and_then(|v| v.checked_add(tag))
            .ok_or(ParseError::OutOfBounds)?;
        if end > pkt.len() {
            return Err(ParseError::OutOfBounds);
        }
        if acc_len + tag + 1 > MAX_NAME_LEN {
            return Err(ParseError::NameTooLong);
        }

        labels.push(pkt[offset + 1..end].to_vec());
        acc_len += tag + 1;
        offset = end;
    }
}

/// Parses a single DNS Question entry starting at `offset`.
pub fn parse_question(pkt: &[u8], offset: usize) -> Result<(DnsQuestion, usize), ParseError> {
    let (labels, after_name) = parse_name(pkt, offset)?;
    let qtype = read_u16_be(pkt, after_name)?;
    let qclass = read_u16_be(pkt, after_name + 2)?;
    Ok((
        DnsQuestion {
            labels,
            qtype,
            qclass,
        },
        after_name + 4,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_truncated_header_matches_lean() {
        assert_eq!(parse_header(&[0u8; 11]), Err(ParseError::TruncatedHeader));
        let hdr = parse_header(&[
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ])
        .unwrap();
        assert_eq!(hdr.id, 0x1234);
        assert_eq!(hdr.qd_count, 1);
    }

    #[test]
    fn parses_root_and_standard_domain() {
        assert_eq!(parse_name(&[0x00], 0), Ok((vec![], 1)));

        // "example.com."
        let pkt = b"\x07example\x03com\x00";
        let (labels, next) = parse_name(pkt, 0).unwrap();
        assert_eq!(labels, vec![b"example".to_vec(), b"com".to_vec()]);
        assert_eq!(next, pkt.len());
    }

    #[test]
    fn parses_valid_backward_compression_pointer() {
        // Offset 0: "\x03com\x00" (5 bytes)
        // Offset 5: "\x07example\xC0\x00" -> points back to offset 0
        let mut pkt = Vec::new();
        pkt.extend_from_slice(b"\x03com\x00");
        pkt.extend_from_slice(b"\x07example");
        pkt.extend_from_slice(&[0xC0, 0x00]);

        let (labels, next) = parse_name(&pkt, 5).unwrap();
        assert_eq!(labels, vec![b"example".to_vec(), b"com".to_vec()]);
        assert_eq!(next, pkt.len());
    }

    #[test]
    fn rejects_self_and_mutual_compression_loops_cwe_835() {
        // Self-pointer at offset 0: 0xC0 0x00 (matches Lean theorem `parseName_self_pointer_rejected`)
        assert_eq!(parse_name(&[0xC0, 0x00], 0), Err(ParseError::CompressionLoop));

        // Mutual 2-node loop: offset 0 -> 2, offset 2 -> 0 (forward pointer rejected immediately)
        assert_eq!(
            parse_name(&[0xC0, 0x02, 0xC0, 0x00], 0),
            Err(ParseError::CompressionLoop)
        );
    }

    #[test]
    fn rejects_oob_and_reserved_labels_cwe_125() {
        assert_eq!(parse_name(&[], 0), Err(ParseError::OutOfBounds));
        assert_eq!(parse_name(&[0xC0], 0), Err(ParseError::OutOfBounds));
        assert_eq!(parse_name(&[0x05, b'a', b'b'], 0), Err(ParseError::OutOfBounds));
        assert_eq!(parse_name(&[0x40, b'a'], 0), Err(ParseError::InvalidLabelLength));
    }

    #[test]
    fn rejects_name_exceeding_255_bytes_rfc1035() {
        // 5 labels of 60 bytes each = 5 * 61 = 305 > 255
        let mut pkt = Vec::new();
        for _ in 0..5 {
            pkt.push(60);
            pkt.extend_from_slice(&[b'a'; 60]);
        }
        pkt.push(0);
        assert_eq!(parse_name(&pkt, 0), Err(ParseError::NameTooLong));
    }

    #[test]
    fn parses_full_dns_question() {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(b"\x04rust\x04lang\x03org\x00");
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
        let (q, end) = parse_question(&pkt, 0).unwrap();
        assert_eq!(q.domain_string(), "rust.lang.org");
        assert_eq!(q.qtype, 1);
        assert_eq!(q.qclass, 1);
        assert_eq!(end, pkt.len());
    }
}
