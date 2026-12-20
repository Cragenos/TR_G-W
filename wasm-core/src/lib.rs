//! Minimal safe core for the log translator, compiled to WASM.
//!
//! The regex work uses the `regex` crate: its matching engine runs in linear
//! time, so a user-supplied pattern cannot freeze the tab (ReDoS).
//!
//! ABI (no wasm-bindgen): the JS side writes into the shared input buffer,
//! calls a function, and reads the length-prefixed answer from the output
//! buffer.

use regex::Regex;

const BUFFER_SIZE: usize = 1024 * 1024;

static mut INPUT: [u8; BUFFER_SIZE] = [0; BUFFER_SIZE];
static mut OUTPUT: [u8; BUFFER_SIZE] = [0; BUFFER_SIZE];
static mut CACHE: Option<(String, Regex)> = None;

/// Pointer to the shared input buffer the JS side writes into.
///
/// # Safety
/// The returned pointer is valid until the next call into the module.
#[no_mangle]
pub unsafe extern "C" fn input_buffer() -> *mut u8 {
    std::ptr::addr_of_mut!(INPUT) as *mut u8
}

/// Pointer to the shared output buffer the JS side reads answers from.
///
/// # Safety
/// The returned pointer is valid until the next call into the module.
#[no_mangle]
pub unsafe extern "C" fn output_buffer() -> *const u8 {
    std::ptr::addr_of!(OUTPUT) as *const u8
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
    if first < 0x80 {
        1
    } else if first >> 5 == 0b110 {
        2
    } else if first >> 4 == 0b1110 {
        3
    } else {
        4
    }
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

/// Compile (or reuse) a pattern. Returns None for patterns the crate rejects
/// (e.g. lookarounds or backreferences, which JS supports) - the JS side then
/// falls back to its own engine.
unsafe fn get_regex(pattern: &str) -> Option<&'static Regex> {
    let cache = &mut *std::ptr::addr_of_mut!(CACHE);
    let needs_compile = match cache {
        Some((cached, _)) => cached != pattern,
        None => true,
    };
    if needs_compile {
        match Regex::new(pattern) {
            Ok(compiled) => *cache = Some((pattern.to_owned(), compiled)),
            Err(_) => *cache = None,
        }
    }
    match cache {
        Some((_, compiled)) => Some(compiled),
        None => None,
    }
}

/// Input layout for the regex entry points: pattern in `INPUT[..pattern_len]`,
/// text right after it.
unsafe fn regex_inputs(pattern_len: usize, text_len: usize) -> Option<(String, &'static [u8])> {
    let input = &*std::ptr::addr_of!(INPUT);
    if pattern_len + text_len > input.len() {
        return None;
    }
    let pattern = String::from_utf8_lossy(&input[..pattern_len]).into_owned();
    Some((pattern, &input[pattern_len..pattern_len + text_len]))
}

/// 1 when the pattern matches, 0 when it does not, -1 when Rust cannot handle
/// the pattern (bad syntax, lookarounds, backreferences) - JS falls back.
///
/// # Safety
/// Call after writing pattern and text into the input buffer.
#[no_mangle]
pub unsafe extern "C" fn regex_test(pattern_len: usize, text_len: usize) -> i32 {
    let Some((pattern, text)) = regex_inputs(pattern_len, text_len) else {
        return -1;
    };
    let text = String::from_utf8_lossy(text);
    match get_regex(&pattern) {
        Some(compiled) => {
            if compiled.is_match(&text) {
                1
            } else {
                0
            }
        }
        None => -1,
    }
}

/// Writes `count` (u32) followed by `count` pairs of `start`/`end` (u32) into
/// the output buffer and returns the number of matches, or -1 when Rust cannot
/// handle the pattern.
///
/// # Safety
/// Call after writing pattern and text into the input buffer.
#[no_mangle]
pub unsafe extern "C" fn regex_spans(pattern_len: usize, text_len: usize) -> i32 {
    let Some((pattern, text)) = regex_inputs(pattern_len, text_len) else {
        return -1;
    };
    let text = String::from_utf8_lossy(text);
    let Some(compiled) = get_regex(&pattern) else {
        return -1;
    };
    let out = &mut *std::ptr::addr_of_mut!(OUTPUT);
    let max_pairs = (out.len() - 4) / 8;
    let mut count = 0usize;
    for found in compiled.find_iter(&text) {
        if count >= max_pairs {
            break;
        }
        let base = 4 + count * 8;
        out[base..base + 4].copy_from_slice(&(found.start() as u32).to_le_bytes());
        out[base + 4..base + 8].copy_from_slice(&(found.end() as u32).to_le_bytes());
        count += 1;
    }
    out[..4].copy_from_slice(&(count as u32).to_le_bytes());
    count as i32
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

    #[test]
    fn regex_runs_in_linear_time() {
        // A pattern that would backtrack catastrophically in a backtracking
        // engine: the crate finishes quickly.
        let re = Regex::new(r"(a+)+$").unwrap();
        let text = "a".repeat(10_000) + "b";
        assert!(!re.is_match(&text));
    }
}
