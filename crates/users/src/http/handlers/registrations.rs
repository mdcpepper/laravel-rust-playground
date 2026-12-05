//! Guest registration for a new, unverified user account.

use laravel::prelude::*;

use crate::{AccountPassword, UserEmail, UserName, UsersService, http::resources::CreatedAccount};

/// Public registration fields.
#[laravel::input]
#[validate(anyone)]
#[serde(deny_unknown_fields)]
pub(crate) struct Registration {
    /// Display name of the account.
    #[validate(required, max_length(255))]
    name: UserName,

    /// Email address used for sign-in.
    #[validate(required, email, max_length(254))]
    email: UserEmail,

    /// Exact password chosen by the guest.
    password: AccountPassword,
}

/// Creates an unverified account and leaves the caller signed out.
///
/// # Errors
///
/// Returns a field error for an invalid password or duplicate email, or an error if hashing or storage fails.
pub(crate) async fn store(
    service: Inject<UsersService>,
    Valid(input): Valid<Registration>,
) -> laravel::Result<(StatusCode, Json<CreatedAccount>)> {
    let user = service.register(input.name, input.email, input.password).await?;

    Ok((
        StatusCode::CREATED,
        Json(CreatedAccount {
            user: user.into(),
            roles: Vec::new(),
        }),
    ))
}
