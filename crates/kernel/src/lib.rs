//! Shared pagination, ULID parsing, PostgreSQL transaction checks and verified string sets.

use laravel::str::Ulid;

pub mod database;
pub mod identifiers;
pub mod pagination;
pub mod sorted_set;

pub use identifiers::{AccessTokenId, InvitationId, TenancyId, TenantId, UserId};

/// Parses a case-insensitive, 26-character ULID.
///
/// Checks the round trip because the decoder discards overflowing high bits.
///
/// # Errors
///
/// Returns an error if the input is malformed or exceeds the 128-bit ULID range.
pub fn parse_ulid(value: &str) -> Result<Ulid, &'static str> {
    value
        .parse::<Ulid>()
        .ok()
        .filter(|id| id.to_string().eq_ignore_ascii_case(value))
        .ok_or("Enter a valid 26-character ULID.")
}

#[cfg(test)]
mod tests {
    use super::parse_ulid;

    /// Lowercase identifiers retain their value and overflowing encodings are rejected.
    #[test]
    fn parses_only_representable_ulids() {
        let id = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

        assert_eq!(
            parse_ulid(&id.to_ascii_lowercase()).map(|parsed| parsed.to_string()),
            Ok(id.to_owned())
        );

        assert!(parse_ulid("80000000000000000000000000").is_err());
    }
}
