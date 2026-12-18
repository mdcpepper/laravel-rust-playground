//! Request fixtures for tests that change grants between issuance and use.

use std::sync::Arc;

use laravel::{
    axum::{extract::FromRequestParts, http::Request},
    http,
};
use laravel_http::auth::{AuthCache, RequestUser};

use crate::{GrantRoles, UserPermissions, repository::RolesRepository, testing::TestAccount};

use super::{Actor, RequestScope};

impl<R: RolesRepository> Actor<TestAccount, R> {
    /// Runs an action test inside the request that issued its permits.
    ///
    /// Tests can change grants or probe locks between obtaining a permit and
    /// consuming it. The actor uses the repository selected by the test host.
    /// Permission resolution and transaction checks follow the production path.
    ///
    /// # Errors
    ///
    /// Propagates errors from the extractor or the test.
    pub(crate) async fn in_request(
        account: TestAccount,
        exercise: impl AsyncFnOnce(Self) -> laravel::Result<()>,
    ) -> laravel::Result<()> {
        RequestScope::run(async { exercise(Self::extract(account).await?).await }).await
    }

    /// Supplies the guard's account to the production extractor in an active test scope.
    ///
    /// Give each request its own guard cache. Otherwise Laravel falls back to
    /// the enclosing test context and a second grantor can inherit the first.
    ///
    /// # Errors
    ///
    /// Returns the extractor's error if the account or request cannot be resolved.
    pub(crate) async fn extract(account: TestAccount) -> laravel::Result<Self> {
        let (mut parts, ()) = Request::new(()).into_parts();
        parts.extensions.insert(AuthCache::default());
        RequestUser::insert(&mut parts.extensions, account);
        Self::from_request_parts(&mut parts, &()).await
    }
}

/// Simulates an earlier extractor having resolved permissions for a different identity.
#[http::middleware]
pub(crate) async fn other_accounts_snapshot(mut request: http::Request, next: http::Next) -> http::Response {
    request.extensions_mut().insert(Arc::new(UserPermissions {
        id: TestAccount::new().id,
        permissions: vec![GrantRoles::PERMISSION],
    }));

    next.run(request).await
}
