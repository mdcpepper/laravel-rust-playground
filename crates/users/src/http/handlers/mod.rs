//! Registration, sessions, personal access tokens, invitations and user listing.
//!
//! Directory access and invitation management use [`api_credentials`](roles::api_credentials()).
//! [Token issuance and revocation](crate::access_tokens) have separate credential checks.

use crate::ListUsersAction;

pub(crate) mod access_tokens;
pub(crate) mod invitation_acceptances;
pub(crate) mod invitation_resends;
pub(crate) mod invitations;
pub(crate) mod list;
pub(crate) mod registrations;
pub mod sessions;

/// User routes registered by the database-backed users provider.
pub type Users = list::Users<ListUsersAction>;

/// `OpenAPI` operations and wire schemas contributed by the users package.
#[derive(Debug, utoipa::OpenApi)]
#[openapi(paths(
    registrations::operations::store,
    sessions::store,
    access_tokens::credential::store,
    access_tokens::personal::store,
    access_tokens::personal::destroy,
    list::operations::index,
    invitations::operations::store,
    invitations::operations::destroy,
    invitation_resends::operations::store,
    invitation_acceptances::operations::store,
))]
pub struct UsersApi;
