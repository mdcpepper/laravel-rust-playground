//! Shared ULID parsing and PostgreSQL transaction support.

use laravel::str::Ulid;

pub mod database;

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
