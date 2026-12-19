//! Registers account actions, the session provider, bearer lookup and account routes.

use std::marker::PhantomData;

use laravel::{
    config::{Config, Env},
    container::Registrar,
    cookie::EncryptCookies,
    foundation::ServiceProvider,
    http::middleware::PreventRequestForgery,
    session::StartSession,
};

use crate::{
    AcceptInvitationAction, CancelInvitationAction, CreateAccountAction, InviteUsers, IssueInvitationAction, ListUsers,
    ListUsersAction, RegisterUserAction, ResendInvitationAction, User,
    actions::{
        AcknowledgeInvitationDeliveryAction, AuthenticateAccessTokenAction, ClaimInvitationDeliveryAction,
        IssueAccessTokenAction, RevokeAccessTokenAction,
    },
    http::{
        handlers::{
            access_tokens::{CredentialTokens, PersonalTokens},
            invitation_acceptances::InvitationAcceptances,
            invitation_resends::InvitationResends,
            invitations::Invitations,
            list::Users,
            registrations::Registrations,
            sessions,
        },
        middleware::{GuestAttemptLimit, SessionOnly},
    },
    repository::authentication::register_session_provider,
    repository::{
        AccessTokenRepository, DatabaseAccessTokenRepository, DatabaseInvitationRepository, DatabaseUsersRepository,
        InvitationRepository, UsersRepository,
    },
};

laravel::db::migrations!(fn migrations = "database/migrations");

/// Registers account routes and storage, including the user and session tables.
///
/// Install the [roles provider](roles::RolesServiceProvider) for [`User`]
/// and configure [session authentication](crate::configure_session_auth).
/// The directory and inviter routes use [`api_credentials`](roles::api_credentials()).
/// Guest registration, invitation acceptance, sign-in and [token management](crate::access_tokens)
/// each have their own credential requirements.
pub type UsersServiceProvider = Provider<DatabaseUsersRepository, DatabaseInvitationRepository>;

/// Registers account actions with the repositories selected by the host.
#[derive(Debug, Default)]
pub struct Provider<R, I, T = DatabaseAccessTokenRepository>(PhantomData<(R, I, T)>);

impl<R: UsersRepository + Default, I: InvitationRepository + Default, T: AccessTokenRepository + Default>
    ServiceProvider for Provider<R, I, T>
{
    fn config(&self, config: &mut Config, _: &Env) {
        config.set(roles::BearerProvider(crate::access_tokens::lookup::<T>));
        ListUsers::PERMISSION.register(config);
        InviteUsers::PERMISSION.register(config);
    }

    fn register(&self, app: &mut Registrar) {
        app.instance(RegisterUserAction::<R>::default());
        app.instance(AcceptInvitationAction::<I>::default());
        app.instance(ListUsersAction::<R>::default());
        app.instance(IssueInvitationAction::<R, I>::default());
        app.instance(CancelInvitationAction::<I>::default());
        app.instance(ResendInvitationAction::<I>::default());
        app.instance(CreateAccountAction::<R>::default());
        app.instance(ClaimInvitationDeliveryAction::<I>::default());
        app.instance(AcknowledgeInvitationDeliveryAction::<I>::default());
        app.instance(AuthenticateAccessTokenAction::<T>::default());
        app.instance(IssueAccessTokenAction::<T>::default());
        app.instance(RevokeAccessTokenAction::<T>::default());

        register_session_provider(app);

        app.migrations().add(migrations());

        app.routing().api(|route| {
            route
                .post("/credential-tokens", CredentialTokens::store::<T>)
                .middleware(GuestAttemptLimit::SIGN_IN);

            route
                .middleware(roles::browser_session())
                .middleware(SessionOnly::<T>::default())
                .middleware(PreventRequestForgery::new())
                .group(|route| {
                    route.post("/tokens", PersonalTokens::store::<T>);
                    route.delete("/tokens/{token}", PersonalTokens::destroy::<T>);
                });

            route
                .post("/sessions", sessions::store)
                .middleware(EncryptCookies::default())
                .middleware(StartSession)
                .middleware(PreventRequestForgery::new())
                .middleware(GuestAttemptLimit::SIGN_IN);

            route
                .post("/invitations/accept", InvitationAcceptances::store::<I>)
                .middleware(EncryptCookies::default())
                .middleware(StartSession)
                .middleware(GuestAttemptLimit::INVITATION_ACCEPTANCE);

            route
                .post("/register", Registrations::store::<R>)
                .middleware(EncryptCookies::default())
                .middleware(StartSession)
                .middleware(GuestAttemptLimit::REGISTRATION);

            route
                .post("/invitations", Invitations::store::<R, I>)
                .middleware(roles::api_credentials::<User>());

            route
                .post("/invitations/{invitation}/resend", InvitationResends::store::<I>)
                .middleware(roles::api_credentials::<User>());

            route
                .delete("/invitations/{invitation}", Invitations::destroy::<I>)
                .middleware(roles::api_credentials::<User>());

            route
                .get("/users", Users::<ListUsersAction<R>>::index)
                .middleware(roles::api_credentials::<User>());
        });
    }
}
