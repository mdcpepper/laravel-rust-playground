//! JSON representations of user accounts, invitations and personal access tokens.

use laravel::str::Ulid;

mod user;

pub(crate) use user::{CreatedAccount, CreatedInvitation, UserResource};

use crate::access_tokens::IssuedToken;

/// The creation response exposes the secret only after the token and its scopes commit.
#[derive(utoipa::ToSchema, serde::Serialize)]
#[schema(
    description = "Save `token` now. You can only retrieve it once. Keep `id` to revoke the token later.",
    example = json!({"id": "01arz3ndektsv4rrffq69g5fax", "token": "<bearer secret>"})
)]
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
