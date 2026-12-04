//! Creation of an invited staff account.

use laravel::prelude::*;
use roles::{Authorized, CreateStaff};

use crate::{User, UsersService, http::resources::CreatedAccount, staff::CreateStaffInput};

/// Creates a pending account with its approved initial roles.
///
/// # Errors
///
/// Returns a permission denial, a field error or a storage error.
pub(crate) async fn store(
    creator: Authorized<User, CreateStaff>,
    service: Inject<UsersService>,
    Valid(input): Valid<CreateStaffInput>,
) -> laravel::Result<(StatusCode, Json<CreatedAccount>)> {
    let (user, roles) = service.create_staff(creator.permit(), input).await?;

    Ok((
        StatusCode::CREATED,
        Json(CreatedAccount {
            user: user.into(),
            roles,
        }),
    ))
}
