//! Amounts of money as the account screens show them.

/// An amount in cents: the sign and the whole amount, or the amount with two digits of
/// cents; another currency than euro, dollar, or pound shows its code ("CHF 3").
pub(crate) fn money(currency: &str, cents: u64) -> String {
    let sign = match currency.to_ascii_lowercase().as_str() {
        "eur" => "€".to_owned(),
        "usd" => "$".to_owned(),
        "gbp" => "£".to_owned(),
        other => format!("{} ", other.to_ascii_uppercase()),
    };
    if cents.is_multiple_of(100) {
        format!("{sign}{}", cents / 100)
    } else {
        format!("{sign}{}.{:02}", cents / 100, cents % 100)
    }
}
