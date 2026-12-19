//! Shared API errors, pagination, ULID parsing, PostgreSQL transaction checks and verified string sets.

use laravel::str::Ulid;

pub mod api_errors;
pub mod database;
pub mod identifiers;
pub mod pagination;
pub mod sorted_set;

pub use identifiers::{AccessTokenId, InvitationId, TenancyId, TenantId, UserId};

/// Parses a case-insensitive, 26-character ULID.
///
/// The resulting identifier displays and serializes in lowercase.
///
/// # Errors
///
/// Returns an error if the input is malformed or exceeds the 128-bit ULID range.
pub fn parse_ulid(value: &str) -> Result<Ulid, &'static str> {
    value
        .parse()
        .map_err(|_invalid_ulid| "Enter a valid 26-character ULID.")
}

#[cfg(test)]
mod tests {
    use super::parse_ulid;

    /// Both cases produce the same lowercase identifier and overflowing encodings are rejected.
    #[test]
    fn parses_only_representable_ulids() {
        let id = "01arz3ndektsv4rrffq69g5fav";

        assert_eq!(parse_ulid(id).map(|parsed| parsed.to_string()), Ok(id.to_owned()));
        assert_eq!(parse_ulid(&id.to_ascii_uppercase()), parse_ulid(id));

        assert!(parse_ulid("80000000000000000000000000").is_err());
    }
}
