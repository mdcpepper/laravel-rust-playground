//! Typed ULIDs identify a record. They do not prove that the caller can access it.
//!
//! ```
//! use kernel::UserId;
//! let id: UserId = "01ARZ3NDEKTSV4RRFFQ69G5FAV".parse()?;
//! assert_eq!(id.to_string(), "01arz3ndektsv4rrffq69g5fav");
//! assert!("80000000000000000000000000".parse::<UserId>().is_err());
//! # Ok::<(), &'static str>(())
//! ```
//!
//! ```compile_fail,E0308
//! use kernel::{TenantId, TenancyId};
//! fn organisation(tenancy: TenancyId) -> TenantId { tenancy }
//! ```
//!
//! ```compile_fail,E0308
//! use kernel::{UserId, TenancyId};
//! fn account(tenancy: TenancyId) -> UserId { tenancy }
//! ```
//!
//! ```compile_fail,E0308
//! use kernel::{AccessTokenId, InvitationId};
//! fn credential(invitation: InvitationId) -> AccessTokenId { invitation }
//! ```

use std::{fmt, str::FromStr};

use laravel::str::Ulid;

/// Gives each domain identifier the same checked parser and ULID representation.
macro_rules! identifier {
    ($name:ident, $description:literal) => {
        #[doc = $description]
        #[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, serde::Serialize)]
        #[serde(transparent)]
        pub struct $name(Ulid);

        impl From<Ulid> for $name {
            fn from(id: Ulid) -> Self {
                Self(id)
            }
        }

        impl From<$name> for Ulid {
            fn from(id: $name) -> Self {
                id.0
            }
        }

        impl FromStr for $name {
            type Err = &'static str;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                crate::parse_ulid(value).map(Self)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }
    };
}

identifier!(UserId, "A global account.");
identifier!(TenantId, "An independent organisation.");
identifier!(TenancyId, "One period of account access to an organisation.");
identifier!(InvitationId, "An invitation to join an organisation.");
identifier!(AccessTokenId, "A personal access token, distinct from its secret.");
