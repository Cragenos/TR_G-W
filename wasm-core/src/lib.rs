//! Minimal safe core for the log translator, compiled to WASM.
//!
//! Goal of this spike: prove that the risky text processing can live in a
//! memory-safe language with a linear-time regex engine, while the UI stays JS.
//! No dependencies - a tiny hand-written scanner is enough for the spike.
//!
//! ABI (no wasm-bindgen): `mask_ipv4(ptr, len)` returns a pointer to a buffer
//! whose first 4 bytes are the little-endian output length, followed by UTF-8.

static mut INPUT: [u8; 65536] = [0; 65536];
static mut OUTPUT: [u8; 65536] = [0; 65536];

/// Pointer to the shared input buffer the JS side writes into.
///
/// # Safety
/// The returned pointer is valid until the next call into the module.
#[no_mangle]
pub unsafe extern "C" fn input_buffer() -> *mut u8 {
    std::ptr::addr_of_mut!(INPUT) as *mut u8
}

/// Replace IPv4 addresses with `[IP-N]` placeholders, numbering each distinct
/// address once, in order of first appearance.
pub fn mask_ipv4_text(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut seen: Vec<String> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if let Some((end, ip)) = match_ipv4(bytes, i) {
            let token = match seen.iter().position(|known| known == ip) {
                Some(index) => format!("[IP-{}]", index + 1),
                None => {
                    seen.push(ip.to_string());
                    format!("[IP-{}]", seen.len())
                }
            };
            out.push_str(&token);
            i = end;
        } else {
            // Copy one UTF-8 code point untouched.
            let ch_len = utf8_len(bytes[i]);
            out.push_str(&text[i..i + ch_len]);
            i += ch_len;
        }
    }
    out
}

fn utf8_len(first: u8) -> usize {
    if first < 0x80 { 1 } else if first >> 5 == 0b110 { 2 } else if first >> 4 == 0b1110 { 3 } else { 4 }
}

/// Match a dotted-quad starting at `start`; returns its end and text.
fn match_ipv4(bytes: &[u8], start: usize) -> Option<(usize, &str)> {
    let mut pos = start;
    for part in 0..4 {
        let begin = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() && pos - begin < 3 {
            pos += 1;
        }
        if pos == begin || pos - begin > 3 {
            return None;
        }
        let value: u32 = std::str::from_utf8(&bytes[begin..pos]).ok()?.parse().ok()?;
        if value > 255 {
            return None;
        }
        if part < 3 {
            if pos >= bytes.len() || bytes[pos] != b'.' {
                return None;
            }
            pos += 1;
        }
    }
    let text = std::str::from_utf8(&bytes[start..pos]).ok()?;
    Some((pos, text))
}

/// WASM entry point: masks IPv4 in the input slice.
///
/// # Safety
/// `ptr` must point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn mask_ipv4(ptr: *const u8, len: usize) -> *const u8 {
    let input = std::slice::from_raw_parts(ptr, len);
    let text = String::from_utf8_lossy(input);
    let masked = mask_ipv4_text(&text);
    let bytes = masked.as_bytes();
    let out = &mut *std::ptr::addr_of_mut!(OUTPUT);
    let n = bytes.len().min(out.len() - 4);
    out[..4].copy_from_slice(&(n as u32).to_le_bytes());
    out[4..4 + n].copy_from_slice(&bytes[..n]);
    out.as_ptr()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_and_numbers_distinct_addresses() {
        assert_eq!(mask_ipv4_text("a 10.0.0.5 b 10.0.0.6 c 10.0.0.5"), "a [IP-1] b [IP-2] c [IP-1]");
    }

    #[test]
    fn leaves_non_addresses_alone() {
        assert_eq!(mask_ipv4_text("version 1.2.3 i 999.1.2.3"), "version 1.2.3 i 999.1.2.3");
        assert_eq!(mask_ipv4_text("bez adresow"), "bez adresow");
        assert_eq!(mask_ipv4_text("zażółć 10.0.0.5 gęślą"), "zażółć [IP-1] gęślą");
    }
}
