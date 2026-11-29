//! Minimal zero-dependency WebAssembly FFI shim around the `#![forbid(unsafe_code)]`
//! `verified-dns-rs` crate for the live browser security playground.

use verified_dns_rs::{parse_name, ParseError};

const BUF_CAP: usize = 4096;
static mut INPUT: [u8; BUF_CAP] = [0u8; BUF_CAP];
static mut OUTPUT: [u8; BUF_CAP] = [0u8; BUF_CAP];

#[no_mangle]
pub extern "C" fn input_ptr() -> *mut u8 {
    core::ptr::addr_of_mut!(INPUT).cast::<u8>()
}

#[no_mangle]
pub extern "C" fn output_ptr() -> *const u8 {
    core::ptr::addr_of!(OUTPUT).cast::<u8>()
}

#[no_mangle]
pub extern "C" fn max_buf_len() -> usize {
    BUF_CAP
}

/// Parses `INPUT[..len]` starting at `offset` using the verified Rust parser.
///
/// Returns:
/// - `>= 0`: byte length of the parsed domain string written to `OUTPUT`
/// - `-1`: TruncatedHeader
/// - `-2`: OutOfBounds (CWE-125)
/// - `-3`: InvalidLabelLength (RFC 1035 §2.3.4)
/// - `-4`: CompressionLoop (CWE-835)
/// - `-5`: NameTooLong (RFC 1035 §2.3.4)
#[no_mangle]
pub extern "C" fn parse_dns_name_wasm(len: usize, offset: usize) -> i32 {
    let safe_len = len.min(BUF_CAP);
    // SAFETY: Single-threaded WASM linear memory; JS writes INPUT before calling.
    let slice = unsafe { core::slice::from_raw_parts(core::ptr::addr_of!(INPUT).cast::<u8>(), safe_len) };

    match parse_name(slice, offset) {
        Ok((labels, next_off)) => {
            let domain = if labels.is_empty() {
                ".".to_string()
            } else {
                labels
                    .iter()
                    .map(|l| String::from_utf8_lossy(l))
                    .collect::<Vec<_>>()
                    .join(".")
            };
            let formatted = format!("{domain} (next_offset={next_off})");
            let bytes = formatted.as_bytes();
            let copy_len = bytes.len().min(BUF_CAP);
            // SAFETY: Single-threaded WASM linear memory; JS reads OUTPUT after return.
            unsafe {
                let dst = core::slice::from_raw_parts_mut(core::ptr::addr_of_mut!(OUTPUT).cast::<u8>(), copy_len);
                dst.copy_from_slice(&bytes[..copy_len]);
            }
            copy_len as i32
        }
        Err(ParseError::TruncatedHeader) => -1,
        Err(ParseError::OutOfBounds) => -2,
        Err(ParseError::InvalidLabelLength) => -3,
        Err(ParseError::CompressionLoop) => -4,
        Err(ParseError::NameTooLong) => -5,
    }
}
