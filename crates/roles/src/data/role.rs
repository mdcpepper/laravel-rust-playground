//! Account roles and the permissions they grant.

use std::future::{self, ready};

use laravel::{
    routing::Params,
    str::Ulid,
    validation::{Field, RuleError, Sometimes, ValidationRule},
};
use serde::{Deserialize, Serialize};

use kernel::database::checked::Column;

use crate::{Permission, PermissionKey, Policy, UserPermissions};

/// Stable identifier used by role routes and assignments. Renaming a role
/// changes only its display name.
#[derive(
    utoipa::ToSchema, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, laravel::Newtype, sqlx::Type,
)]
#[serde(transparent)]
#[sqlx(transparent)]
#[schema(
    description = "Permanent key of up to 255 characters. Start with an ASCII letter or digit. \
    The remaining characters can also include dots, hyphens and underscores."
)]
pub struct RoleKey(String);

impl Column<String> for RoleKey {}

impl RoleKey {
    /// Wraps a key without validating it or looking it up.
    pub fn new(key: impl Into<String>) -> Self {
        Self(key.into())
    }

    /// Borrows the stored key.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this key fits storage and can be used as a literal route segment.
    pub(crate) fn is_valid(&self) -> bool {
        let mut bytes = self.0.bytes();

        self.0.len() <= 255
            && bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
            && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    }
}

/// A runtime role and its selected permission keys.
#[laravel::input]
#[derive(utoipa::ToSchema)]
#[validate(authenticated)]
#[serde(deny_unknown_fields)]
#[derive(Debug, laravel::db::FromRow)]
#[schema(
    description = "Give the role a unique key and a nonblank, single-line name of up to 255 characters. \
    Omit `grantable_roles` to start with no assignment rules."
)]
pub struct RoleDefinition {
    /// Stable identifier shared by assignments and API routes.
    pub key: RoleKey,

    /// Editable display name.
    pub name: String,

    /// Required selection, stored as distinct permission keys in lexical order.
    #[validate(present, KeyArray)]
    #[db(json, rename = "permissions!")]
    pub permissions: Vec<String>,

    /// Direct targets this role may grant when it also supplies `roles.grant`.
    #[serde(default)]
    #[validate(KeyArray)]
    #[db(json, rename = "grantable_roles!")]
    pub grantable_roles: Vec<RoleKey>,
}

impl RoleDefinition {
    /// Checks the display name against the limits of a single-line catalog entry.
    ///
    /// # Errors
    ///
    /// Returns a name field error for blank, oversized or control-containing names.
    pub(crate) fn validate_name(name: &str) -> laravel::Result<()> {
        if name.trim().is_empty() || name.chars().count() > 255 || name.chars().any(char::is_control) {
            laravel::validation::invalid!(name => "Enter a display name of up to 255 characters without control characters.");
        }

        Ok(())
    }
}

/// Authority to read the permission and role catalogs and create roles.
///
/// [`EditRole`] checks the same `roles.manage` permission and binds the
/// decision to a particular role key.
///
/// An account with `roles.manage` can change which permissions a role supplies.
/// Assigning that role to another account requires `roles.grant` and a rule for the target role.
/// The call below fails because `GrantRoleAction::execute` expects `&Permit<GrantRoles>`
/// and receives `&Permit<ManageRoles>`. Even an actor who holds both
/// permissions must request a [grant permit](crate::Permit) for the recipient.
///
/// ```compile_fail,E0308
/// # use laravel::db::Transaction;
/// # use roles::{ManageRoles, Permit, RoleKey, GrantRoleAction};
/// # async fn grant(action: &GrantRoleAction, permit: &Permit<ManageRoles>, tx: &mut Transaction<'_>) {
/// action.execute(permit, tx, Ok(RoleKey::new("reviewers").into())).await;
/// # }
/// ```
#[derive(Debug)]
pub struct ManageRoles {
    /// Account authorized to manage role policy.
    pub actor_id: Ulid,
}

impl ManageRoles {
    /// Full authority over role definitions, including those assigned to the actor.
    pub const PERMISSION: Permission = <Self as PermissionKey>::PERMISSION;
}

impl PermissionKey for ManageRoles {
    const PERMISSION: Permission = Permission::new("roles.manage");
}

impl Policy for ManageRoles {
    type Requires = Self;

    type Input = ();
    type Target = Self;

    fn authorize_target(actor: &UserPermissions, (): ()) -> impl Future<Output = laravel::Result<Self>> + Send {
        future::ready(Ok(Self { actor_id: actor.id() }))
    }
}

/// Management authority bound to the role named in the route.
///
/// The policy checks `roles.manage` and validates the route key before
/// retaining it. The action uses that key to lock and edit one definition.
/// The assignment below would substitute a different role after approval.
/// Rust rejects it because the permit exposes the approved target through
/// a shared reference. To edit a second role, authorize its key separately.
///
/// ```compile_fail,E0594
/// # use roles::{EditRole, Permit, RoleKey};
/// async fn redirect(permit: &Permit<EditRole>) -> laravel::Result<()> {
///     permit.target()?.role = RoleKey::new("another");
///
///     Ok(())
/// }
/// ```
#[derive(Debug)]
pub struct EditRole {
    /// Account authorized to edit policy.
    pub actor_id: Ulid,

    /// Stable key of the role to edit.
    pub role: RoleKey,
}

impl Policy for EditRole {
    type Requires = ManageRoles;

    type Input = laravel::Result<Params<RoleKey>>;
    type Target = Self;

    fn authorize_target(
        actor: &UserPermissions,
        input: Self::Input,
    ) -> impl Future<Output = laravel::Result<Self>> + Send {
        future::ready(input.and_then(|Params(role)| {
            if !role.is_valid() {
                return Err(laravel::abort(404));
            }

            Ok(Self {
                actor_id: actor.id(),
                role,
            })
        }))
    }
}

/// Policy changes requested for an existing role.
#[laravel::input]
#[derive(utoipa::ToSchema)]
#[validate(authenticated)]
#[serde(deny_unknown_fields)]
#[derive(Debug)]
#[schema(
    description = "Changes to the role's display name, permissions or assignment rules. \
    Omit any field to keep its current value."
)]
pub struct RoleChanges {
    /// New display name, if supplied.
    #[schema(value_type = String, required = false)]
    pub name: Sometimes<String>,

    /// Replacement selection, including an empty set to remove all permissions.
    #[validate(KeyArray)]
    #[schema(value_type = Vec<String>, required = false)]
    pub permissions: Sometimes<Vec<String>>,

    /// Replacement targets. Omission preserves the role’s current rules.
    #[validate(KeyArray)]
    #[schema(value_type = Vec<RoleKey>, required = false)]
    pub grantable_roles: Sometimes<Vec<RoleKey>>,
}

/// Requires a supplied selection to be a JSON array of string keys, including for an empty set.
#[derive(Debug)]
pub struct KeyArray;

impl ValidationRule for KeyArray {
    fn validate(&self, field: &Field<'_>) -> impl Future<Output = Result<(), RuleError>> + Send {
        ready(
            if field.value.is_none_or(|value| {
                value
                    .as_array()
                    .is_some_and(|keys| keys.iter().all(|key| key.as_str().is_some()))
            }) {
                Ok(())
            } else {
                Err(field.reject("Select an array of keys."))
            },
        )
    }
}

/// Laravel abilities for evaluating requirements and checking grant recipients.
#[derive(Debug)]
pub(crate) struct RolePolicy;

#[laravel::auth::policy]
impl RolePolicy {
    /// Checks the policy's permission expression before authorizing its target.
    pub(crate) fn meets_requirement(actor: &UserPermissions, rule: crate::PermissionRule) -> bool {
        actor.has_required_permissions(rule)
    }

    /// A grant must go to an account other than the actor.
    pub(super) fn is_different_recipient(actor: &UserPermissions, recipient: Ulid) -> bool {
        actor.id() != recipient
    }
}

#[cfg(test)]
mod tests {
    use laravel::testing::prelude::*;
    use sqlx::{Connection, PgConnection};

    use crate::testing::roles_app;
    use test_postgres::database_url;

    use super::*;

    /// Direct `SQLx` callers can bind and decode both a role key and a PostgreSQL array of keys.
    #[laravel::test(app = roles_app)]
    async fn role_keys_round_trip_through_sqlx(_app: Application) -> laravel::Result<()> {
        let mut connection = PgConnection::connect(&database_url().await?).await?;

        let key = RoleKey::new("reviewers");
        let keys = [key.clone(), RoleKey::new("coordinators")];

        let (stored_key, stored_keys): (RoleKey, Vec<RoleKey>) = sqlx::query_as("SELECT $1::text, $2::text[]")
            .bind(&key)
            .bind(keys.as_slice())
            .fetch_one(&mut connection)
            .await?;

        assert_eq!(stored_key, key);
        assert_eq!(stored_keys, keys);

        Ok(())
    }

    /// The display-name limit counts Unicode characters and includes the 255th.
    #[test]
    fn display_name_character_limit_is_inclusive() {
        assert!(RoleDefinition::validate_name(&"é".repeat(255)).is_ok());
        assert!(RoleDefinition::validate_name(&"é".repeat(256)).is_err());
    }
}
