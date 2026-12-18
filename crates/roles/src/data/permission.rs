//! Permission keys declared by the installed service providers.

use std::collections::BTreeSet;

use laravel::config::Config;

use crate::Permission;

impl Permission {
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
///
/// Catalog membership only means a key is available for role definitions.
/// For the [effective permissions](crate::UserPermissions) of the current
/// request, call `permissions().await?` on an [`ActingUser`](crate::ActingUser).
/// A protected operation requires its own [permit](crate::Permit).
#[derive(Clone, Debug)]
pub struct PermissionCatalog(BTreeSet<&'static str>);

impl PermissionCatalog {
    /// Lists registered storage keys in lexical order.
    pub fn keys(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.0.iter().copied()
    }

    /// Resolves a request field to a sorted set of declared permission keys.
    ///
    /// # Errors
    ///
    /// Returns a validation error on the supplied field for any undeclared key.
    pub fn select(&self, field: &'static str, mut keys: Vec<String>) -> laravel::Result<Vec<String>> {
        if keys.iter().any(|key| !self.0.contains(key.as_str())) {
            return Err(laravel::validation::InvalidInput::new()
                .with(field, "Choose only permissions declared by the application.")
                .into());
        }

        keys.sort_unstable();
        keys.dedup();

        Ok(keys)
    }

    /// Resolves a stored key to a declaration without reading any account's assignments.
    ///
    /// # Errors
    ///
    /// Returns an error if no installed provider declared the key.
    pub fn decode(&self, key: &str) -> laravel::Result<Permission> {
        self.0
            .get(key)
            .copied()
            .map(Permission::new)
            .ok_or_else(|| laravel::Error::msg(format!("Unknown permission in role catalog: {key}")))
    }
}
