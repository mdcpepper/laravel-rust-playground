//! Registers account actions, session provider and account routes.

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
    ListUsersAction, RegisterUserAction, ResendInvitationAction,
    actions::{AcknowledgeInvitationDeliveryAction, ClaimInvitationDeliveryAction},
    http::{
        handlers::{
            invitation_acceptances::InvitationAcceptances, invitation_resends::InvitationResends,
            invitations::Invitations, list::Users, registrations::Registrations, sessions,
        },
        middleware::GuestAttemptLimit,
    },
    repository::{DatabaseInvitationRepository, DatabaseUsersRepository, InvitationRepository, UsersRepository},
    session_auth::SessionUserProvider,
};

/// Registers account routes and storage, including the user and session tables.
pub type UsersServiceProvider = Provider<DatabaseUsersRepository, DatabaseInvitationRepository>;

/// Registers account actions with the repositories selected by the host.
#[derive(Debug, Default)]
pub struct Provider<R, I>(PhantomData<(R, I)>);

impl<R: UsersRepository + Default, I: InvitationRepository + Default> ServiceProvider for Provider<R, I> {
    fn config(&self, config: &mut Config, _: &Env) {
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
        app.instance(SessionUserProvider);

        app.migrations().add(laravel::db::migrations!("database/migrations"));

        app.routing().api(|route| {
            route
                .post("/sessions", sessions::store)
                .middleware(EncryptCookies::default())
                .middleware(StartSession)
                .middleware(PreventRequestForgery::new())
                .middleware(GuestAttemptLimit::SIGN_IN);

            route
                .post(
                    "/invitations/accept",
                    InvitationAcceptances::<AcceptInvitationAction<I>>::store,
                )
                .middleware(EncryptCookies::default())
                .middleware(StartSession)
                .middleware(GuestAttemptLimit::INVITATION_ACCEPTANCE);

            route
                .post("/register", Registrations::<RegisterUserAction<R>>::store)
                .middleware(EncryptCookies::default())
                .middleware(StartSession)
                .middleware(GuestAttemptLimit::REGISTRATION);

            route
                .post("/invitations", Invitations::<IssueInvitationAction<R, I>>::store)
                .middleware(EncryptCookies::default())
                .middleware(StartSession)
                .middleware(PreventRequestForgery::new());

            route
                .post(
                    "/invitations/{invitation}/resend",
                    InvitationResends::<ResendInvitationAction<I>>::store,
                )
                .middleware(EncryptCookies::default())
                .middleware(StartSession)
                .middleware(PreventRequestForgery::new());

            route
                .delete(
                    "/invitations/{invitation}",
                    Invitations::<CancelInvitationAction<I>>::destroy,
                )
                .middleware(EncryptCookies::default())
                .middleware(StartSession)
                .middleware(PreventRequestForgery::new());

            route
                .get("/users", Users::<ListUsersAction<R>>::index)
                .middleware(EncryptCookies::default())
                .middleware(StartSession);
        });
    }
}
