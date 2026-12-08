//! Check that rewriting a parsed JSON document preserves all its values.

use std::collections::BTreeSet;

pub(super) fn check(mut text: &str) -> Result<(), &'static str> {
    check_value(&mut text)
}

// The JSON parser has already validated the grammar and limited the nesting.
// Walk the original tokens too, since Value omits duplicate keys and can round numbers.
fn check_value(text: &mut &str) -> Result<(), &'static str> {
    *text = text.trim_start();
    match text.as_bytes()[0] {
        b'{' => {
            take(text, '{');
            let mut seen = BTreeSet::new();
            while !text.trim_start().starts_with('}') {
                let key = serde_json::from_str::<String>(string_token(text)).expect("parsed key");
                if !seen.insert(key) {
                    return Err("has a duplicate JSON key.");
                }
                take(text, ':');
                check_value(text)?;
                take(text, ',');
            }
            take(text, '}');
        }
        b'[' => {
            take(text, '[');
            while !text.trim_start().starts_with(']') {
                check_value(text)?;
                take(text, ',');
            }
            take(text, ']');
        }
        b'"' => {
            string_token(text);
        }
        b't' | b'n' => *text = &text[4..],
        b'f' => *text = &text[5..],
        _ => {
            let end = text
                .find(|character: char| {
                    !matches!(character, '0'..='9' | '+' | '-' | '.' | 'e' | 'E')
                })
                .unwrap_or(text.len());
            let (source, rest) = text.split_at(end);
            *text = rest;
            let number: serde_json::Number = serde_json::from_str(source).expect("parsed number");
            let source = decimal(source);
            if source.is_none() || source != decimal(&number.to_string()) {
                return Err("has a JSON number that Apassy cannot save without changing it.");
            }
        }
    }
    Ok(())
}

fn take(text: &mut &str, delimiter: char) {
    *text = text.trim_start();
    if let Some(rest) = text.strip_prefix(delimiter) {
        *text = rest;
    }
}

fn string_token<'a>(text: &mut &'a str) -> &'a str {
    let input = text.trim_start();
    let mut escaped = false;
    for (index, byte) in input.bytes().enumerate().skip(1) {
        if byte == b'"' && !escaped {
            let (token, rest) = input.split_at(index + 1);
            *text = rest;
            return token;
        }
        escaped = byte == b'\\' && !escaped;
    }
    unreachable!("parsed string")
}

fn decimal(text: &str) -> Option<(bool, String, i64)> {
    let negative = text.starts_with('-');
    let text = text.strip_prefix('-').unwrap_or(text);
    let (mantissa, exponent) = text.split_once(['e', 'E']).unwrap_or((text, "0"));
    let (integral, fractional) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{integral}{fractional}");
    let digits = digits.trim_start_matches('0');
    if digits.is_empty() {
        return Some((negative, String::new(), 0));
    }
    let significant = digits.trim_end_matches('0');
    let exponent = exponent
        .parse::<i64>()
        .ok()?
        .checked_sub(i64::try_from(fractional.len()).ok()?)?
        .checked_add(i64::try_from(digits.len() - significant.len()).ok()?)?;
    Some((negative, significant.to_owned(), exponent))
}
