//! JSON representations of user accounts.

mod user;

pub(crate) use user::{CreatedAccount, CreatedInvitation, UserResource};

use crate::access_tokens::IssuedToken;

/// The secret is serialized exactly once, after issuance commits.
#[derive(utoipa::ToSchema, serde::Serialize)]
pub(crate) struct CreatedToken {
    /// Identifier the owner can use to revoke the credential.
    id: laravel::str::Ulid,

    /// Plaintext bearer secret returned on creation.
    token: String,
}

impl From<IssuedToken> for CreatedToken {
    fn from(issued: IssuedToken) -> Self {
        Self {
            id: issued.id,
            token: issued.token,
        }
    }
}
