//! Guest registration for a new, unverified user account.

use std::marker::PhantomData;

use laravel::{db, prelude::*};

use crate::{
    AccountPassword, UserEmail, UserName, actions::register_user::Action as RegisterUser,
    http::resources::CreatedAccount, repository::UsersRepository,
};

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

/// Guest registration through the injected action.
pub(crate) struct Registrations<S>(PhantomData<S>);

impl<R: UsersRepository> Registrations<RegisterUser<R>> {
    /// `POST /api/register` creates an unverified account for a guest.
    ///
    /// Send exactly these three fields.
    ///
    /// ```json
    /// {
    ///   "name": "Alex Lee",
    ///   "email": "alex@example.com",
    ///   "password": "a long example password"
    /// }
    /// ```
    ///
    /// Leading and trailing whitespace is trimmed from `name` and `email`.
    /// The name must be nonblank and at most 255 characters. The email must
    /// be valid and at most 254 characters. The password must contain 15–128
    /// characters, including any spaces at either end.
    ///
    /// Returns `201` with the account's ULID and an empty `roles` array.
    /// At the 48-hour deadline, an expired invitation releases its address for a new account.
    /// The caller stays signed out. Registration sends no email.
    ///
    /// ```json
    /// {
    ///   "id": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
    ///   "name": "Alex Lee",
    ///   "email": "alex@example.com",
    ///   "roles": []
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// - `403` if already signed in. The existing session is preserved.
    /// - `422` for invalid or unexpected fields, including `roles`. An address
    ///   held by an active account or a live invitation is an `email` error.
    ///   [Uniqueness checks](UserEmail) ignore case and surrounding whitespace.
    /// - `429` after five attempts per IP in an hour, including invalid submissions.
    ///   `Retry-After` gives the wait in seconds.
    ///
    /// Hashing or storage failures leave no new account.
    pub(crate) async fn store(
        register: Inject<RegisterUser<R>>,
        Valid(input): Valid<Registration>,
    ) -> laravel::Result<(StatusCode, Json<CreatedAccount>)> {
        let password = input.password.hash().await?;

        let user = db::transaction(async |tx| register.execute(tx, input.name, input.email, password).await).await?;

        Ok((
            StatusCode::CREATED,
            Json(CreatedAccount {
                user: user.into(),
                roles: Vec::new(),
            }),
        ))
    }
}
