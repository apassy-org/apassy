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

#[cfg(test)]
mod tests {
    use super::{check, decimal};

    /// The shortest digits of a double and its decimal exponent `n`, so that the value
    /// is 0.DIGITS × 10^n. Rust and JavaScript both take the closest shortest digits. In
    /// an exact tie JavaScript takes the even digit, Rust can take the other one.
    fn shortest(value: f64) -> (String, i32) {
        let split = |text: String| {
            let (mantissa, exponent) = text.split_once('e').unwrap();
            (mantissa.replace('.', ""), exponent.parse::<i32>().unwrap())
        };
        let (digits, exponent) = split(format!("{:e}", value.abs()));
        // A double has at most 767 significant decimal digits, so this text is exact.
        let (exact, exact_exponent) = split(format!("{:.800e}", value.abs()));
        let k = digits.len();
        let tie = exact.as_bytes()[k] == b'5' && exact[k + 1..].bytes().all(|byte| byte == b'0');
        let truncated = &exact[..k];
        if tie && truncated.as_bytes()[k - 1] % 2 == 0 {
            return (truncated.to_owned(), exact_exponent + 1);
        }
        (digits, exponent + 1)
    }

    /// The text of a double as JavaScript writes it (`Number.prototype.toString`).
    fn javascript(value: f64) -> String {
        let (digits, n) = shortest(value);
        let k = digits.len() as i32;
        let sign = if value < 0.0 { "-" } else { "" };
        let body = if k <= n && n <= 21 {
            format!("{digits}{}", "0".repeat((n - k) as usize))
        } else if 0 < n && n <= 21 {
            format!("{}.{}", &digits[..n as usize], &digits[n as usize..])
        } else if -6 < n && n <= 0 {
            format!("0.{}{digits}", "0".repeat((-n) as usize))
        } else {
            let rest = if k > 1 {
                format!(".{}", &digits[1..])
            } else {
                String::new()
            };
            let exponent = n - 1;
            let plus = if exponent >= 0 { "+" } else { "" };
            format!("{}{rest}e{plus}{exponent}", &digits[..1])
        };
        format!("{sign}{body}")
    }

    /// The same digits in exponent form, with a small or a capital E.
    fn exponent_form(value: f64, letter: char) -> String {
        let (digits, n) = shortest(value);
        let sign = if value < 0.0 { "-" } else { "" };
        let rest = if digits.len() > 1 {
            format!(".{}", &digits[1..])
        } else {
            String::new()
        };
        format!("{sign}{}{rest}{letter}{}", &digits[..1], n - 1)
    }

    /// Check the text, then write the parsed document as setup does and compare.
    fn round_trip(number: &str) -> Result<(), String> {
        let source = format!("{{\"lastCost\":{number}}}");
        let parsed: serde_json::Value =
            serde_json::from_str(&source).map_err(|error| format!("{number}: {error}"))?;
        check(&source).map_err(|reason| format!("{number}: {reason}"))?;
        let written = serde_json::to_string_pretty(&parsed).unwrap();
        let reread: serde_json::Value = serde_json::from_str(&written).unwrap();
        let text = written
            .split_once(": ")
            .and_then(|(_, rest)| rest.strip_suffix("\n}"))
            .ok_or_else(|| format!("{number}: unexpected output {written}"))?;
        if decimal(text) != decimal(number) {
            return Err(format!("{number} was written as {text}"));
        }
        let expected: f64 = number.parse().unwrap();
        if reread["lastCost"].as_f64() != Some(expected) {
            return Err(format!("{number} changed its value"));
        }
        Ok(())
    }

    #[test]
    fn shortest_doubles_are_accepted_and_written_back_unchanged() {
        for number in [
            "39.430133835633676",
            "0.30000000000000004",
            "1.7976931348623157e308",
            "5e-324",
            "2.2250738585072014E-308",
            "-1.5e+300",
            "123456789012345680000",
            "0.1",
            "1658206780088562.2",
            "-1052730259603333.2",
        ] {
            round_trip(number).unwrap();
        }
        // A fixed seed, so a failure can be reproduced. All exponents and up to 17 digits.
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut tested = 0;
        let mut failures = Vec::new();
        while tested < 10_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let value = f64::from_bits(state);
            if !value.is_finite() || value == 0.0 {
                continue;
            }
            tested += 1;
            for text in [
                javascript(value),
                exponent_form(value, 'e'),
                exponent_form(value, 'E'),
            ] {
                if let Err(failure) = round_trip(&text) {
                    failures.push(failure);
                }
            }
        }
        assert!(
            failures.is_empty(),
            "{} refused, for example {:?}",
            failures.len(),
            &failures[..failures.len().min(5)]
        );
    }

    #[test]
    fn numbers_that_a_double_cannot_hold_are_refused() {
        for number in [
            "1.1234567890123456789",
            "1e400",
            "18446744073709551617",
            "0.30000000000000001",
        ] {
            let source = format!("{{\"value\":{number}}}");
            let parsed = serde_json::from_str::<serde_json::Value>(&source);
            assert!(
                parsed.is_err() || check(&source).is_err(),
                "{number} was accepted"
            );
        }
        assert_eq!(check(r#"{"k":1,"k":2}"#), Err("has a duplicate JSON key."));
    }
}
