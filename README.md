# 🌐 `verified-dns-rs` — Formally Verified RFC 1035 DNS Wire-Format Parser (Lean 4 + `#![forbid(unsafe_code)]` Rust)

[![CI](https://github.com/meerlinconrad-ops/verified-dns-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/meerlinconrad-ops/verified-dns-rs/actions/workflows/ci.yml)
[![Lean 4](https://img.shields.io/badge/Lean-4.35.0_(Pure)-blue.svg)](https://lean-lang.org/)
[![Rust](https://img.shields.io/badge/Rust-forbid(unsafe__code)-orange.svg)](https://www.rust-lang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> **Zero-Mathlib Lean 4 formal proofs eliminating classic DNS parser CVEs (compression pointer infinite loops & out-of-bounds reads), paired 1:1 with a zero-dependency `#![forbid(unsafe_code)]` Rust crate.**
>
> 🚀 **[Try the Live WebAssembly Security Playground →](https://meerlinconrad-ops.github.io/verified-dns-rs/)** (runs the actual Rust crate compiled to `.wasm` side-by-side against the vulnerable C parser!)

---

## Why This Exists

DNS wire-format parsers sit on the front line of internet infrastructure and have a decades-long history of critical CVEs in C implementations (`BIND`, `dnsmasq`, `glibc`):
- **CWE-835 (Infinite Loop DoS):** Crafted RFC 1035 compression pointers (`0xC0 0x00` self-loops or mutual cycles) hang naive resolvers forever.
- **CWE-125 (Out-of-Bounds Read):** Truncated 2-byte pointers or label lengths extending past the UDP payload read adjacent heap/stack memory.
- **CWE-120 (Buffer Overflow):** Unchecked label expansion overflows fixed 255-byte name buffers.

Compare [`c-legacy/dns_vulnerable.c`](c-legacy/dns_vulnerable.c) against our formally verified Lean 4 specification ([`src/VerifiedDns.lean`](src/VerifiedDns.lean)) and `#![forbid(unsafe_code)]` Rust crate ([`rust/src/lib.rs`](rust/src/lib.rs)).

---

## 1. Machine-Checked Security Theorems (Lean 4, 0 `sorry`, Builds in ~2s)

Pure Lean 4 (no Mathlib download required):

| Theorem | Guarantee |
|---|---|
| `parseHeader_short_fails` | Any packet `< 12` bytes returns `.error .truncatedHeader` |
| `parseNameAux_zero_fuel` | Fuel exhaustion always terminates with `.error .compressionLoop` |
| `parseName_oob_fails` / `parseName_empty_fails` | Any out-of-bounds offset or empty packet returns `.error .outOfBounds` (eliminates CWE-125) |
| `parseName_self_pointer_rejected` | Self-referencing pointer `0xC0 0x00` is rejected with `.error .compressionLoop` (eliminates CWE-835) |
| `parseName_truncated_pointer_rejected` | Truncated pointer `0xC0` at EOF is rejected with `.error .outOfBounds` |
| `parseName_reserved_label_rejected` | Reserved/oversized label byte `0x40` (64) is rejected with `.error .invalidLabelLength` |
| `parseName_labels_le_63` | **Inductive proof over all packets:** every returned label has `size <= 63` (RFC 1035 §2.3.4) |

```bash
lake build VerifiedDns
```

---

## 2. `#![forbid(unsafe_code)]` Rust Crate (`rust/`)

1:1 translation of the verified Lean 4 parser with zero external dependencies:

```rust
use verified_dns_rs::{parse_header, parse_name, parse_question, ParseError};

// Rejects classic CWE-835 DNS compression-pointer self-loop immediately
assert_eq!(parse_name(&[0xC0, 0x00], 0), Err(ParseError::CompressionLoop));

// Parses valid RFC 1035 wire names & backward compression pointers safely
let pkt = b"\x07example\x03com\x00";
let (labels, next) = parse_name(pkt, 0).unwrap();
assert_eq!(labels, vec![b"example".to_vec(), b"com".to_vec()]);
assert_eq!(next, pkt.len());
```

```bash
cd rust
cargo test
cargo clippy --all-targets -- -D warnings
cargo doc --no-deps
```

---

## Part of the Verified Security & Local-AI Ecosystem

- 🛡️ [`agent-audit`](https://github.com/meerlinconrad-ops/agent-audit) — Zero-dependency `#![forbid(unsafe_code)]` Rust CLI security scanner for AI agents, MCP configs & local LLMs
- 🔏 [`verified-asn1-rs`](https://github.com/meerlinconrad-ops/verified-asn1-rs) — Pure Lean 4 Canonical ASN.1 DER Parser (eliminating CWE-190 & CWE-125) + Safe Rust
- 🔐 [`otp-verification`](https://github.com/meerlinconrad-ops/otp-verification) — Formally verified Cryptography (Lean 4) + Affine-Key Rust + Local-AI MLX/TRL LoRA Flywheel
- 🌐 [`verified-dns-rs`](https://github.com/meerlinconrad-ops/verified-dns-rs) — Formally verified RFC 1035 DNS Wire-Format Parser (Lean 4 + Rust)
