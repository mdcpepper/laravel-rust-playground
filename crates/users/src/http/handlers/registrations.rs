//! Guest registration for a new, unverified user account.

use laravel::{db, prelude::*};

use kernel::api_errors::{ApiError, ValidationErrors};

use crate::{
    AccountPassword, RegisterUserAction, UserEmail, UserName, http::resources::CreatedAccount,
    repository::UsersRepository,
};

/// Public registration fields.
#[laravel::input]
#[derive(utoipa::ToSchema)]
#[validate(anyone)]
#[serde(deny_unknown_fields)]
#[schema(description = "Surrounding spaces are trimmed from the name and email. All password characters count.")]
pub(crate) struct Registration {
    /// Display name of the account.
    #[validate(required, max_length(255))]
    name: UserName,

    /// Email address used for sign-in.
    #[validate(required, email, max_length(254))]
    email: UserEmail,

    /// Exact password chosen by the guest.
    #[schema(value_type = String, format = Password, write_only, min_length = 15, max_length = 128)]
    password: AccountPassword,
}

/// Guest registration through the injected action.
pub(crate) struct Registrations;

#[api_docs_macros::documented(operations)]
impl Registrations {
    /// Register an account.
    ///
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
    /// The caller stays signed out. Registration creates no tenancy and sends no email.
    ///
    /// ```json
    /// {
    ///   "id": "01arz3ndektsv4rrffq69g5fav",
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
    ///   Uniqueness checks ignore case and surrounding whitespace.
    /// - `429` after five attempts per IP in an hour, including invalid submissions.
    ///   `Retry-After` gives the wait in seconds.
    ///
    /// Hashing or storage failures leave no new account.
    #[utoipa::path(
        post, path = "/api/register", tag = "Users",
        operation_id = "registerAccount",
        summary = "Register a new account",
        description = "Supply a name, email and a password of 15–128 characters. \
            The account starts unverified, with no roles or organisation memberships. \
            Registration sends no email.\n\nSign in separately with `POST /api/sessions`.",
        request_body(
            content = Registration,
            example = json!({"name": "Alex Lee", "email": "alex@example.com", "password": "an example password"})
        ),
        responses(
            (status = 201, description = "Account registered", body = CreatedAccount),
            (status = 403, description = "Caller is already signed in",
                body = ApiError, example = json!(ApiError::FORBIDDEN)),
            (status = 422, description = "Invalid fields or an email held by an account or pending invitation.",
                body = ValidationErrors,
                example = json!(ValidationErrors::example(
                    "password", "The password must be between 15 and 128 characters."
                ))),
            (status = 429, description = "Five attempts per IP per hour. `Retry-After` gives the wait in seconds.",
                body = ApiError, example = json!(ApiError::TOO_MANY_REQUESTS)),
        )
    )]
    pub(crate) async fn store<R: UsersRepository>(
        register: Inject<RegisterUserAction<R>>,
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
