//! JSON representations of user accounts, invitations and personal access tokens.

use laravel::str::Ulid;

mod user;

pub(crate) use user::{CreatedAccount, CreatedInvitation, UserResource};

use crate::access_tokens::IssuedToken;

/// The creation response exposes the secret only after the token and its scopes commit.
#[derive(utoipa::ToSchema, serde::Serialize)]
pub(crate) struct CreatedToken {
    /// Identifier the owner can use to revoke the credential.
    id: Ulid,

    /// Plaintext bearer secret returned on creation.
    token: String,
}

impl From<IssuedToken> for CreatedToken {
    fn from(issued: IssuedToken) -> Self {
        Self {
            id: issued.id.into(),
            token: issued.token,
        }
    }
}
