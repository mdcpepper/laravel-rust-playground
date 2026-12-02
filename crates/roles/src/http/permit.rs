//! Extracts a permit for the signed-in account before dispatching a protected handler.

use std::{future::Future, pin::Pin};

use laravel::{
    auth::{Authenticatable, Authenticated},
    axum::{extract::FromRequestParts, http::request::Parts},
    container::Inject,
    db,
    str::Ulid,
};

use crate::{Permit, Requirement, RolesService};

/// The result of authenticating the account on the current request.
type AccountIdFuture<'a> = Pin<Box<dyn Future<Output = laravel::Result<Ulid>> + Send + 'a>>;

/// Resolves account IDs through the application's selected authentication guard.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AccountGuard {
    /// Extracts the configured model and reads its primary key.
    identify: fn(&mut Parts) -> AccountIdFuture<'_>,
}

impl AccountGuard {
    /// Binds role lookups to the same account type as the application's login.
    pub(crate) fn for_user<U: Authenticatable<Id = Ulid>>() -> Self {
        Self {
            identify: |parts| {
                Box::pin(async {
                    let Authenticated(actor) = Authenticated::<U>::from_request_parts(parts, &()).await?;
                    Ok(actor.auth_id())
                })
            },
        }
    }
}

impl<S: Send + Sync, R: Requirement> FromRequestParts<S> for Permit<R> {
    type Rejection = laravel::Error;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> laravel::Result<Self> {
        let guard = Inject::<AccountGuard>::from_request_parts(parts, state).await?;
        let actor_id = (guard.identify)(parts).await?;
        let service = Inject::<RolesService>::from_request_parts(parts, state).await?;
        db::transaction(async |tx| service.authorize(tx, actor_id).await).await
    }
}
