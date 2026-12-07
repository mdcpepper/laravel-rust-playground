//! Permission keys declared by the installed service providers.

use std::collections::BTreeSet;

use laravel::{config::Config, db::AnyTransaction, str::Ulid};

use crate::RolesService;

/// A stable permission key declared by the package that authorizes the operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Permission(&'static str);

impl Permission {
    /// Declares a permission using its database key.
    pub const fn new(key: &'static str) -> Self {
        Self(key)
    }

    /// Returns the key used in the database catalog.
    pub const fn key(self) -> &'static str {
        self.0
    }

    /// Requires the account to hold this permission in the caller's transaction.
    ///
    /// Use this for protected reads. It leaves the grant unlocked, so
    /// a read already in progress can finish after revocation.
    ///
    /// # Errors
    ///
    /// Returns 403 for a missing permission. Service resolution, storage and catalog errors propagate.
    pub async fn require_in(self, tx: &mut AnyTransaction<'_>, actor_id: Ulid) -> laravel::Result<()> {
        laravel::resolve::<RolesService>()
            .await?
            .require_permission_in(tx, actor_id, self)
            .await
    }

    /// Locks one supporting assignment and permission mapping until the caller's transaction ends.
    ///
    /// Returns `false` if the account has no such grant. Proceed with the
    /// protected write only on `true`, using the same transaction.
    ///
    /// # Errors
    ///
    /// Returns a service resolution or storage error.
    pub async fn lock_in(self, tx: &mut AnyTransaction<'_>, actor_id: Ulid) -> laravel::Result<bool> {
        laravel::resolve::<RolesService>()
            .await?
            .lock_permission_in(tx, actor_id, self)
            .await
    }

    /// Adds this declaration to the host's catalog during provider configuration.
    ///
    /// # Panics
    ///
    /// Panics if two declarations use the same key.
    pub fn register(self, config: &mut Config) {
        if let Some(catalog) = config.get_mut::<PermissionCatalog>() {
            assert!(catalog.0.insert(self.key()), "Duplicate permission key: {}", self.key());
        } else {
            config.set(PermissionCatalog(BTreeSet::from([self.key()])));
        }
    }
}

/// The permission declarations contributed by this application's installed packages.
///
/// Providers register keys in configuration and package migrations install
/// them in PostgreSQL. A stored grant for an undeclared key causes permission
/// resolution to fail.
#[derive(Clone, Debug)]
pub struct PermissionCatalog(BTreeSet<&'static str>);

impl PermissionCatalog {
    /// Lists registered storage keys in lexical order.
    pub fn keys(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.0.iter().copied()
    }

    /// Resolves the role definition's permission selection to a sorted set of declared keys.
    ///
    /// # Errors
    ///
    /// Returns a permissions field error for any key the host hasn't declared.
    pub(crate) fn select(&self, mut keys: Vec<String>) -> laravel::Result<Vec<String>> {
        if keys.iter().any(|key| !self.0.contains(key.as_str())) {
            laravel::validation::invalid!(permissions => "Choose only permissions declared by the application.");
        }

        keys.sort_unstable();
        keys.dedup();

        Ok(keys)
    }

    /// Looks up a stored grant among the declarations known to this host.
    ///
    /// # Errors
    ///
    /// Returns an error if no installed provider declared the key.
    pub(crate) fn decode(&self, key: &str) -> laravel::Result<Permission> {
        self.0
            .get(key)
            .copied()
            .map(Permission)
            .ok_or_else(|| laravel::Error::msg(format!("Unknown permission in role catalog: {key}")))
    }
}
