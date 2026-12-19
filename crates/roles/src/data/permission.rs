//! Permission keys declared by the installed service providers.

use laravel::config::Config;
use vstd::prelude::*;

use kernel::sorted_set::SortedStrSet;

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
            config.set(PermissionCatalog(SortedStrSet::singleton(self.key())));
        }
    }
}

verus! {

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
#[derive(Debug)]
pub struct PermissionCatalog(SortedStrSet<'static>);

impl View for PermissionCatalog {
    type V = Seq<Seq<char>>;

    closed spec fn view(&self) -> Self::V { self.0@ }
}

impl Clone for PermissionCatalog {
    fn clone(&self) -> (copy: Self)
        ensures copy@ == self@,
    {
        Self(self.0.clone())
    }
}

impl PermissionCatalog {
    /// Resolve each requested key and build the normalized selection in one pass.
    #[expect(clippy::needless_range_loop, clippy::indexing_slicing, reason = "The loop tracks the validated prefix")]
    #[verifier::loop_isolation(false)]
    fn select_keys(&self, keys: &[String]) -> (out: Option<Vec<String>>)
        ensures
            out.is_some() == keys.deep_view().to_set().subset_of(self@.to_set()),
            out.is_some() ==> out.unwrap().deep_view().to_set() == keys.deep_view().to_set(),
            out.is_some() ==> kernel::sorted_set::ordered(out.unwrap().deep_view()),
    {
        broadcast use {Seq::lemma_take_succ_push, Seq::lemma_push_to_set_commute, Seq::lemma_take_len};

        let ghost wanted = keys.deep_view();
        let mut selected = SortedStrSet::default();

        for i in 0..keys.len()
            invariant
                selected@.to_set() == wanted.take(i as int).to_set(),
                selected@.to_set().subset_of(self@.to_set()),
        {
            let Some(key) = self.0.get(keys[i].as_str()) else {
                assert(wanted.to_set().contains(wanted[i as int]));

                return None;
            };

            selected.insert(key);
        }

        Some(selected.to_strings())
    }

    /// Recover the declaration with exactly the stored string contents.
    fn decode_key(&self, key: &str) -> (out: Option<Permission>)
        ensures
            out.is_some() == self@.contains(key@),
            out.is_some() ==> crate::permission_rule::name(out.unwrap()) == key@,
    {
        Some(Permission::new(self.0.get(key)?))
    }
}

} // verus!

impl PermissionCatalog {
    /// Lists registered storage keys in lexical order.
    pub fn keys(&self) -> impl ExactSizeIterator<Item = &'static str> + '_ {
        self.0.as_slice().iter().copied()
    }

    /// Resolves a request field to a sorted set of declared permission keys.
    ///
    /// # Errors
    ///
    /// Returns a validation error on the supplied field for any undeclared key.
    pub fn select(&self, field: &'static str, keys: impl AsRef<[String]>) -> laravel::Result<Vec<String>> {
        self.select_keys(keys.as_ref()).ok_or_else(|| {
            laravel::validation::InvalidInput::new()
                .with(field, "Choose only permissions declared by the application.")
                .into()
        })
    }

    /// Resolves a stored key to a declaration without reading any account's assignments.
    ///
    /// # Errors
    ///
    /// Returns an error if no installed provider declared the key.
    pub fn decode(&self, key: &str) -> laravel::Result<Permission> {
        self.decode_key(key)
            .ok_or_else(|| laravel::Error::msg(format!("Unknown permission in role catalog: {key}")))
    }
}
