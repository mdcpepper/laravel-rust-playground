//! Request fixtures for tests that change grants between issuance and use.

use std::sync::Arc;

use laravel::{
    axum::{extract::FromRequestParts, http::Request},
    http,
};

use crate::{GrantRoles, UserPermissions, repository::RolesRepository, testing::TestAccount};

use super::{Actor, Credential, RequestScope};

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
    pub(crate) async fn in_request<T>(
        account: TestAccount,
        exercise: impl AsyncFnOnce(Self) -> laravel::Result<T>,
    ) -> laravel::Result<T> {
        Self::with_credential(account, Credential::Session, exercise).await
    }

    /// Supplies a verified account and credential to the production extractor.
    ///
    /// # Errors
    ///
    /// Returns the extractor's error if the account or request cannot be resolved.
    pub(super) async fn with_credential<T>(
        account: TestAccount,
        credential: Credential,
        exercise: impl AsyncFnOnce(Self) -> laravel::Result<T>,
    ) -> laravel::Result<T> {
        let (mut parts, ()) = Request::new(()).into_parts();

        let scope = RequestScope::verified(&mut parts.extensions, account, credential);

        scope
            .run(async { exercise(Self::from_request_parts(&mut parts, &()).await?).await })
            .await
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
