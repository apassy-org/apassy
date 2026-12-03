//! Encoded echoes of a real value, for the run proxy of the Mac, the track proxy of
//! the relay, and the output masking of a run.
//!
//! A service can echo a value that it got in a request in another form: a JSON writer
//! writes `/` as `\/` and `"` as `\"`, an HTML page writes `&` as `&amp;`, a redirect or
//! an error page shows the URL with the value percent-encoded. A search for the raw
//! value misses each of these, so the program would get the value back.
//!
//! - [`Forms`]: every mix of the JSON, HTML, and percent escapes of one value.
//! - [`Pattern`]: the forms with the placeholder of the same length that replaces
//!   them, for a stream that must keep its length.
//! - [`replace`] and [`open_end`]: pairs of one length and patterns, in place.
//! - [`query_echoes`]: the percent-encoded forms of a value that a proxy puts into a
//!   key parameter of the query, with the same forms of its placeholder.
//!
//! The relay copy of this code came first (wydrox/apassy 0d6c5410 and 263e5e66). It
//! moved here so that the Mac and the relay match the same forms.

use zeroize::Zeroizing;

/// HTML numeric entities can have leading zeros (`&#039;`, `&#x002F;`): this many at
/// most are matched.
const MAX_LEADING_ZEROS: usize = 4;

/// A byte of a value that a JSON, HTML, or URL encoder can escape: every byte that is
/// not a letter, a digit, or one of `-_.`, also each byte of a non-ASCII character.
pub fn escapable(byte: u8) -> bool {
    !byte.is_ascii_alphanumeric() && !b"-_.".contains(&byte)
}

/// The result of a match at one offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// A whole form of the value, the longest one that the data has: its length.
    Full(usize),
    /// The data ends inside a possible form of the value, or a longer form than a
    /// whole one can still complete with more data.
    Partial,
    Miss,
}

/// The escaped forms of one value, in any mix.
///
/// - JSON: `\/`, `\"`, `\\` (and `\b`, `\f`, `\n`, `\r`, `\t`), `/` in either
///   case, and `é` of a non-ASCII character, built per code point from UTF-8,
///   with a surrogate pair (`😀`) above U+FFFF.
/// - HTML: `&amp;`, `&lt;`, `&gt;`, `&apos;`, `&quot;`, and decimal and hexadecimal
///   entities (`&#39;`, `&#x2F;`, `&#X2F;`), also with leading zeros (`&#039;`).
/// - Percent-encoding: `%2F` and `%2f`, for a value that went raw in a header and comes
///   back in a URL, or went into a query and comes back in a redirect.
///
/// Each character of the value is one place with its forms; the first form of each
/// place is its raw bytes. Every form can hold the value, so it is erased on drop.
pub struct Forms {
    places: Vec<Vec<Zeroizing<Vec<u8>>>>,
    /// The longest form of the whole value.
    max_len: usize,
}

fn json_u(code: u32, upper: bool) -> Vec<u8> {
    if upper {
        format!("\\u{code:04X}").into_bytes()
    } else {
        format!("\\u{code:04x}").into_bytes()
    }
}

/// The JSON `\u` escape of a code point: one escape, or a surrogate pair above U+FFFF.
fn json_code_point(code: u32, upper: bool) -> Vec<u8> {
    if code <= 0xFFFF {
        return json_u(code, upper);
    }
    let offset = code - 0x10000;
    let mut both = json_u(0xD800 + (offset >> 10), upper);
    both.extend_from_slice(&json_u(0xDC00 + (offset & 0x3FF), upper));
    both
}

/// The short JSON escape of an ASCII byte.
fn json_short(byte: u8) -> Option<&'static [u8]> {
    match byte {
        b'/' => Some(&br"\/"[..]),
        b'"' => Some(&br#"\""#[..]),
        b'\\' => Some(&br"\\"[..]),
        0x08 => Some(&br"\b"[..]),
        0x0C => Some(&br"\f"[..]),
        b'\n' => Some(&br"\n"[..]),
        b'\r' => Some(&br"\r"[..]),
        b'\t' => Some(&br"\t"[..]),
        _ => None,
    }
}

/// The named HTML entity of an ASCII byte.
fn html_named(byte: u8) -> Option<&'static [u8]> {
    match byte {
        b'&' => Some(&b"&amp;"[..]),
        b'<' => Some(&b"&lt;"[..]),
        b'>' => Some(&b"&gt;"[..]),
        b'\'' => Some(&b"&apos;"[..]),
        b'"' => Some(&b"&quot;"[..]),
        _ => None,
    }
}

/// The decimal and hexadecimal HTML entities of a code point, with up to
/// [`MAX_LEADING_ZEROS`] leading zeros, `x` or `X`, and hex digits in either case.
fn html_numeric(code: u32) -> Vec<Vec<u8>> {
    let mut forms = Vec::new();
    for zeros in 0..=MAX_LEADING_ZEROS {
        let zeros = "0".repeat(zeros);
        forms.push(format!("&#{zeros}{code};").into_bytes());
        for mark in ["x", "X"] {
            forms.push(format!("&#{mark}{zeros}{code:x};").into_bytes());
            forms.push(format!("&#{mark}{zeros}{code:X};").into_bytes());
        }
    }
    forms
}

/// The percent-encoding of bytes, in either case.
fn percent(bytes: &[u8], upper: bool) -> Vec<u8> {
    let digits: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut out = Vec::with_capacity(bytes.len() * 3);
    for &byte in bytes {
        out.extend_from_slice(&[
            b'%',
            digits[usize::from(byte >> 4)],
            digits[usize::from(byte & 0x0F)],
        ]);
    }
    out
}

/// Adds `from` to the forms of a place, once.
fn add_form(forms: &mut Vec<Zeroizing<Vec<u8>>>, from: Vec<u8>) {
    let from = Zeroizing::new(from);
    if !forms.iter().any(|form| form.as_slice() == from.as_slice()) {
        forms.push(from);
    }
}

/// The characters of `value`: the bytes of each code point with the code point. A
/// value that is not UTF-8 is cut into bytes; a byte above 0x7F then has no code point.
fn characters(value: &[u8]) -> Vec<(&[u8], Option<u32>)> {
    match std::str::from_utf8(value) {
        Ok(text) => text
            .char_indices()
            .map(|(at, character)| {
                (
                    &value[at..at + character.len_utf8()],
                    Some(u32::from(character)),
                )
            })
            .collect(),
        Err(_) => value
            .iter()
            .enumerate()
            .map(|(at, &byte)| (&value[at..=at], byte.is_ascii().then_some(u32::from(byte))))
            .collect(),
    }
}

impl Forms {
    /// The escaped forms of `value`. `None` when the value is empty or no byte of it
    /// has an escape: a search for the raw value covers it.
    pub fn of(value: &[u8]) -> Option<Self> {
        if value.is_empty() || !value.iter().copied().any(escapable) {
            return None;
        }
        let places: Vec<Vec<Zeroizing<Vec<u8>>>> = characters(value)
            .into_iter()
            .map(|(raw, code)| Self::place(raw, code))
            .collect();
        let max_len = places
            .iter()
            .map(|forms| forms.iter().map(|form| form.len()).max().unwrap_or(1))
            .sum();
        Some(Self { places, max_len })
    }

    /// The forms of one character: its raw bytes first, then its escapes.
    fn place(raw: &[u8], code: Option<u32>) -> Vec<Zeroizing<Vec<u8>>> {
        let mut forms = vec![Zeroizing::new(raw.to_vec())];
        if !raw.iter().copied().any(escapable) {
            return forms;
        }
        for upper in [false, true] {
            add_form(&mut forms, percent(raw, upper));
        }
        let Some(code) = code else {
            return forms;
        };
        if let Ok(byte) = u8::try_from(code)
            && byte.is_ascii()
        {
            if let Some(short) = json_short(byte) {
                add_form(&mut forms, short.to_vec());
            }
            if let Some(named) = html_named(byte) {
                add_form(&mut forms, named.to_vec());
            }
        }
        for upper in [false, true] {
            add_form(&mut forms, json_code_point(code, upper));
        }
        for numeric in html_numeric(code) {
            add_form(&mut forms, numeric);
        }
        forms
    }

    /// The length of the longest form of the whole value.
    pub fn max_len(&self) -> usize {
        self.max_len
    }

    /// Whether `bytes` is the raw value of these forms.
    pub fn is_raw(&self, bytes: &[u8]) -> bool {
        let mut rest = bytes;
        for forms in &self.places {
            let Some(tail) = rest.strip_prefix(forms[0].as_slice()) else {
                return false;
            };
            rest = tail;
        }
        rest.is_empty()
    }

    /// A form of the value that starts at `start` of `data`. Every mix of forms is
    /// tried: each step keeps the offsets that the forms of the place can reach. The
    /// longest whole form wins, so no rest of an escape (`amp;` of `&amp;`) stays
    /// behind. Unless `at_end` (no more data comes), a form that the data ends inside
    /// is `Partial`, also when a shorter form is whole: more data can make the longer
    /// one.
    pub fn match_at(&self, data: &[u8], start: usize, at_end: bool) -> Step {
        let Some(&first) = data.get(start) else {
            return Step::Miss;
        };
        if !self.places[0].iter().any(|form| form[0] == first) {
            return Step::Miss;
        }
        let mut offsets = vec![start];
        let mut partial = false;
        for forms in &self.places {
            let mut next: Vec<usize> = Vec::new();
            for &offset in &offsets {
                let rest = &data[offset..];
                for form in forms {
                    let from = form.as_slice();
                    if rest.len() >= from.len() {
                        let end = offset + from.len();
                        if rest[..from.len()] == *from && !next.contains(&end) {
                            next.push(end);
                        }
                    } else if from.starts_with(rest) {
                        partial = true;
                    }
                }
            }
            if next.is_empty() {
                return if partial && !at_end {
                    Step::Partial
                } else {
                    Step::Miss
                };
            }
            offsets = next;
        }
        if partial && !at_end {
            return Step::Partial;
        }
        let end = offsets.into_iter().max().unwrap_or(start);
        Step::Full(end - start)
    }
}

/// The escaped forms of one value with the placeholder that replaces them.
///
/// A whole form of the value becomes the placeholder, and the bytes that the form has
/// more than the value come after it (the last byte of the placeholder, repeated). So
/// the bytes keep their length and show neither the value nor where it has a byte
/// that an encoder escapes: only the total length shows.
pub struct Pattern {
    forms: Forms,
    placeholder: Vec<u8>,
}

impl Pattern {
    /// The escaped forms of `value`, which `placeholder` replaces. `None` when the
    /// lengths differ or no byte of the value has an escape: the raw pair covers it.
    pub fn escaped(value: &[u8], placeholder: &[u8]) -> Option<Self> {
        if value.len() != placeholder.len() {
            return None;
        }
        Some(Self {
            forms: Forms::of(value)?,
            placeholder: placeholder.to_vec(),
        })
    }

    /// Whether the pair `from` → `to` is the raw value of this pattern with its
    /// placeholder. A pattern replaces that pair: a raw pair would replace the raw
    /// bytes of `…&` in `…&amp;` and leave `amp;` behind, which shows the last
    /// character of the value.
    pub fn covers(&self, from: &[u8], to: &[u8]) -> bool {
        to == self.placeholder.as_slice() && self.forms.is_raw(from)
    }

    /// The length of the longest form of the whole value.
    pub fn max_len(&self) -> usize {
        self.forms.max_len
    }

    /// The bytes that replace a whole form of `len` bytes: the placeholder, then the
    /// last byte of the placeholder for each byte that the form has more.
    pub fn shown(&self, len: usize) -> Vec<u8> {
        let mut shown = self.placeholder.clone();
        let fill = shown.last().copied().unwrap_or(b'x');
        shown.resize(len.max(shown.len()), fill);
        shown
    }

    /// See [`Forms::match_at`].
    pub fn match_at(&self, data: &[u8], start: usize, at_end: bool) -> Step {
        self.forms.match_at(data, start, at_end)
    }
}

/// The first offset of `needle` in `haystack`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Sorts pairs so the longest value goes first: a value that holds a shorter value
/// is replaced whole, and the shorter one does not cut it.
pub fn longest_first<T>(pairs: &mut [T], len: impl Fn(&T) -> usize) {
    pairs.sort_by_key(|pair| std::cmp::Reverse(len(pair)));
}

/// Replaces in place each `from` of `pairs` (each of the length of its `to`), then
/// each whole form of each pattern. `at_end`: no more data follows `data`, so a form
/// that more data could make longer is replaced as it is. Returns true when a value
/// was found.
pub fn replace(
    pairs: &[(&[u8], &[u8])],
    patterns: &[Pattern],
    data: &mut [u8],
    at_end: bool,
) -> bool {
    let mut found = false;
    for (from, to) in pairs {
        if from.is_empty() || from.len() != to.len() {
            continue;
        }
        let mut offset = 0;
        while let Some(position) = find(&data[offset..], from) {
            let at = offset + position;
            data[at..at + to.len()].copy_from_slice(to);
            offset = at + to.len();
            found = true;
        }
    }
    for pattern in patterns {
        let mut offset = 0;
        while offset < data.len() {
            match pattern.match_at(data, offset, at_end) {
                Step::Full(len) => {
                    data[offset..offset + len].copy_from_slice(&pattern.shown(len));
                    offset += len;
                    found = true;
                }
                Step::Partial | Step::Miss => offset += 1,
            }
        }
    }
    found
}

/// The length of the longest end of `data` that is the start of a value of `pairs`,
/// or of a form of a pattern that more data can make longer. A stream holds it back.
pub fn open_end(pairs: &[(&[u8], &[u8])], patterns: &[Pattern], data: &[u8]) -> usize {
    pairs
        .iter()
        .map(|(from, _)| {
            (1..from.len().min(data.len() + 1))
                .rev()
                .find(|&k| data[data.len() - k..] == from[..k])
                .unwrap_or(0)
        })
        .chain(patterns.iter().map(|pattern| {
            (data.len().saturating_sub(pattern.max_len())..data.len())
                .find(|&start| pattern.match_at(data, start, false) == Step::Partial)
                .map_or(0, |start| data.len() - start)
        }))
        .max()
        .unwrap_or(0)
}

/// True for a byte that stays as it is in a query value.
pub fn unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~".contains(&byte)
}

/// Writes `text` percent-encoded. A byte is escaped when it is not unreserved or
/// when `escape_at` is true for its position. `upper` picks the case of the hex digits.
pub fn percent_encode_into(
    text: &str,
    escape_at: impl Fn(usize) -> bool,
    upper: bool,
    out: &mut String,
) {
    let hex: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    for (position, byte) in text.bytes().enumerate() {
        if unreserved(byte) && !escape_at(position) {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(hex[usize::from(byte >> 4)]));
            out.push(char::from(hex[usize::from(byte & 15)]));
        }
    }
}

/// An encoded form of a value that a proxy sent, and the same form of the
/// placeholder, of one length.
pub struct QueryEcho {
    pub sent: Zeroizing<String>,
    pub shown: String,
}

/// The percent-encoded forms of a value in a query parameter, with the same forms of
/// its placeholder: first the upper-case hex that a proxy sends, then the lower-case
/// one when it differs. The placeholder is escaped at each position where the value
/// is, so each pair has the same length. `None` when the lengths differ or the
/// placeholder needs an escape where the value does not (a minted placeholder never
/// does).
pub fn query_echoes(value: &str, placeholder: &str) -> Option<Vec<QueryEcho>> {
    if value.len() != placeholder.len() {
        return None;
    }
    let escaped = |position: usize| !unreserved(value.as_bytes()[position]);
    let mut echoes: Vec<QueryEcho> = Vec::with_capacity(2);
    for upper in [true, false] {
        let mut sent = Zeroizing::new(String::with_capacity(value.len() * 3));
        percent_encode_into(value, |_| false, upper, &mut sent);
        let mut shown = String::with_capacity(sent.len());
        percent_encode_into(placeholder, escaped, upper, &mut shown);
        if sent.len() != shown.len() {
            return None;
        }
        if !upper && echoes.iter().any(|echo| *echo.sent == *sent) {
            continue;
        }
        echoes.push(QueryEcho { sent, shown });
    }
    Some(echoes)
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// A base64 digit of the standard or the URL-safe alphabet, or padding.
pub fn base64_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"+/-_=".contains(&byte)
}

/// The base64 digits that only the bytes of `value` decide when `value` comes after
/// any `offset` bytes (0, 1, or 2) in a base64 text, such as `user:value` in Basic
/// credentials. The digits at both ends that share bits with the bytes around are
/// left out. Standard alphabet; the caller also tries the URL-safe one.
fn base64_inner(value: &[u8], offset: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; offset];
    bytes.extend_from_slice(value);
    let start_bits = 8 * offset;
    let end_bits = 8 * bytes.len();
    let mut out = Vec::new();
    let mut digit = 0;
    while 6 * digit + 6 <= end_bits {
        let bit = 6 * digit;
        if bit >= start_bits {
            let mut code = 0usize;
            for i in 0..6 {
                let at = bit + i;
                let set = bytes[at / 8] >> (7 - at % 8) & 1;
                code = code << 1 | usize::from(set);
            }
            out.push(BASE64[code]);
        }
        digit += 1;
    }
    out
}

/// The shortest value whose base64 digits [`base64_inner`] searches for: shorter
/// values give too few digits to tell from other base64 text.
pub const MIN_BASE64_VALUE: usize = 8;

/// The base64 cores of `value` at each of the three offsets, in the standard and the
/// URL-safe alphabet. A text with one of them has the value base64-encoded (`curl -v`
/// prints `Authorization: Basic <base64 of user:value>`). Empty for a short value.
pub fn base64_cores(value: &[u8]) -> Vec<Zeroizing<Vec<u8>>> {
    if value.len() < MIN_BASE64_VALUE {
        return Vec::new();
    }
    let mut cores: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(6);
    for offset in 0..3 {
        let standard = Zeroizing::new(base64_inner(value, offset));
        let url_safe = Zeroizing::new(
            standard
                .iter()
                .map(|&byte| match byte {
                    b'+' => b'-',
                    b'/' => b'_',
                    other => other,
                })
                .collect::<Vec<u8>>(),
        );
        for core in [standard, url_safe] {
            if !cores.iter().any(|known| known.as_slice() == core.as_slice()) {
                cores.push(core);
            }
        }
    }
    cores
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALUE: &[u8] = b"sk/a&b<c\"d";
    const PLACEHOLDER: &[u8] = b"ph_XXXXXXX";

    fn scrub(data: &[u8], patterns: &[Pattern]) -> Vec<u8> {
        let mut out = data.to_vec();
        replace(&[], patterns, &mut out, true);
        out
    }

    #[test]
    fn forms_need_an_escapable_byte() {
        assert!(Forms::of(b"sk_test_AB-cd_ef.gh").is_none());
        assert!(Forms::of(b"").is_none());
        assert!(Pattern::escaped(VALUE, b"short").is_none());
        assert!(Pattern::escaped(VALUE, PLACEHOLDER).is_some());
    }

    #[test]
    fn every_kind_of_escape_is_replaced_with_the_same_length() {
        let pattern = Pattern::escaped(VALUE, PLACEHOLDER).unwrap();
        for echo in [
            &br#"sk\/a&b<c\"d"#[..],
            b"sk%2Fa%26b%3Cc%22d",
            b"sk%2fa%26b%3cc%22d",
            b"sk/a&amp;b&lt;c&quot;d",
            b"sk&#x2F;a&#38;b&#060;c&#34;d",
            br"sk/a&b<c"d",
        ] {
            let body = [b"{\"x\":\"".as_slice(), echo, b"\"}"].concat();
            let out = scrub(&body, std::slice::from_ref(&pattern));
            assert_eq!(out.len(), body.len());
            assert!(
                out.windows(PLACEHOLDER.len()).any(|w| w == PLACEHOLDER),
                "{}",
                String::from_utf8_lossy(echo)
            );
            assert!(!out.windows(2).any(|w| w == b"sk"), "{}", String::from_utf8_lossy(&out));
        }
    }

    #[test]
    fn a_stream_holds_back_a_partial_form() {
        let pattern = Pattern::escaped(VALUE, PLACEHOLDER).unwrap();
        let patterns = std::slice::from_ref(&pattern);
        assert_eq!(open_end(&[], patterns, b"hello sk%2"), 4);
        assert_eq!(open_end(&[], patterns, b"hello world"), 0);
    }

    #[test]
    fn query_echoes_keep_the_length_and_both_cases() {
        let echoes = query_echoes("a/b+c", "ph_XY").unwrap();
        assert_eq!(echoes.len(), 2);
        assert_eq!(echoes[0].sent.as_str(), "a%2Fb%2Bc");
        assert_eq!(echoes[0].shown, "p%68_%58Y");
        assert_eq!(echoes[1].sent.as_str(), "a%2fb%2bc");
        assert!(echoes.iter().all(|e| e.sent.len() == e.shown.len()));
        assert!(query_echoes("abc", "ph").is_none());
        // A value without an escape has one form.
        assert_eq!(query_echoes("abcdef", "ph_XYZ").unwrap().len(), 1);
    }

    #[test]
    fn base64_cores_find_the_value_after_any_prefix() {
        let value = b"REAL-basic-secret-0123";
        let cores = base64_cores(value);
        for user in ["", "u", "us", "user", "someone@example.com"] {
            let plain = [user.as_bytes(), b":", value].concat();
            let encoded = encode_standard(&plain);
            assert!(
                cores
                    .iter()
                    .any(|core| encoded.windows(core.len()).any(|w| w == core.as_slice())),
                "user {user}"
            );
        }
        assert!(base64_cores(b"short").is_empty());
    }

    fn encode_standard(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in bytes.chunks(3) {
            let b = [
                chunk[0],
                chunk.get(1).copied().unwrap_or(0),
                chunk.get(2).copied().unwrap_or(0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(BASE64[((n >> (18 - 6 * i)) & 63) as usize]);
                } else {
                    out.push(b'=');
                }
            }
        }
        out
    }

    #[test]
    fn longest_first_sorts_by_length() {
        let mut pairs: Vec<(&[u8], &[u8])> = vec![(b"ab", b"xy"), (b"abcd", b"wxyz")];
        longest_first(&mut pairs, |pair| pair.0.len());
        assert_eq!(pairs[0].0, b"abcd");
    }
}
