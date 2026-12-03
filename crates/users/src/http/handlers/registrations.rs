//! Guest registration for a new, unverified user account.

use laravel::{db, hash::PasswordHash, model::FillValue, prelude::*};

use crate::{AccountPassword, NewAccount, UserEmail, UserName, UsersService, http::resources::CreatedAccount};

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
    let account = NewAccount {
        name: input.name,
        email: input.email,
        password: FillValue::<PasswordHash>::fill(input.password).await?,
    };

    let user = db::transaction(async |tx| service.create_account(tx, account).await).await?;

    Ok((
        StatusCode::CREATED,
        Json(CreatedAccount {
            user: user.into(),
            roles: Vec::new(),
        }),
    ))
}
