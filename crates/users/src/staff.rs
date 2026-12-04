//! Manager-authorized creation of invited staff accounts.

use laravel::validation::InvalidInput;

use crate::{NewAccount, UserEmail, UserName};

/// Fields a creator can supply when inviting a staff member.
#[laravel::input]
#[validate(authenticated)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateStaffInput {
    /// Display name of the invitee.
    #[validate(required, max_length(255), not_regex(r"\x00"))]
    name: UserName,

    /// Address to receive the invitation.
    #[validate(required, email, max_length(254))]
    email: UserEmail,

    /// Optional initial roles in addition to the implicit staff assignment.
    #[serde(default)]
    roles: Vec<String>,
}

impl CreateStaffInput {
    /// Converts validated input into a passwordless account and whether to include the manager role.
    ///
    /// # Errors
    ///
    /// Returns a roles field error for an unsupported role.
    pub(crate) fn into_account(self) -> laravel::Result<(NewAccount, bool)> {
        let mut manager = false;

        for role in self.roles {
            match role.as_str() {
                "staff" => {}
                "manager" => manager = true,
                _ => {
                    return Err(InvalidInput::new()
                        .with("roles", "The selected role is invalid.")
                        .into());
                }
            }
        }

        Ok((
            NewAccount {
                name: self.name,
                email: self.email,
                password: "!".into(),
            },
            manager,
        ))
    }
}

#[cfg(test)]
mod tests {
    use laravel::{db, http::StatusCode, testing::prelude::*};
    use roles::CreateStaff;

    use crate::{
        User, UsersService,
        testing::{acting_user, assign_reader, users_app},
    };

    use super::CreateStaffInput;

    /// Revoking the creator's permission after permit issuance stops all creation writes.
    #[laravel::test(app = users_app)]
    async fn a_revoked_staff_creation_permit_cannot_create_an_account(app: Application) -> laravel::Result<()> {
        let creator = User::factory().create().await?;

        assign_reader(&creator).await?;

        db::table("role_permissions")
            .insert(db::values! { role: "reader", permission: CreateStaff::PERMISSION.key() })
            .await?;

        let permit = acting_user(&app, &creator).await?.permit::<CreateStaff>(()).await?;

        db::table("role_permissions")
            .filter(db::col("role").eq("reader"))
            .filter(db::col("permission").eq(CreateStaff::PERMISSION.key()))
            .delete()
            .await?;

        let input = CreateStaffInput {
            name: "Invitee".into(),
            email: "invitee@example.test".into(),
            roles: vec![],
        };

        let result = app.resolve::<UsersService>().await.create_staff(&permit, input).await;

        assert_eq!(result.err().map(|error| error.status()), Some(StatusCode::FORBIDDEN));

        app.assert_database_count("users", 1).await;
        app.assert_database_count("user_roles", 1).await;
        app.assert_database_count("staff_invitations", 0).await;

        Ok(())
    }
}
