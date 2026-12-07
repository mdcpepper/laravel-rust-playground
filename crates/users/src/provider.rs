//! Registers the account service, session provider and account routes.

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
    InviteUsers, ListUsers, UsersService,
    actions::{accept_invitation, cancel_invitation, issue_invitation, list_users, register_user, resend_invitation},
    http::{
        handlers::{
            invitation_acceptances::InvitationAcceptances, invitation_resends::InvitationResends,
            invitations::Invitations, list::Users, registrations::Registrations, sessions,
        },
        middleware::GuestAttemptLimit,
    },
    repository::{InvitationRepository, UsersRepository},
    service::Service,
    session_auth::SessionUserProvider,
};

/// Registers account routes and storage, including the user and session tables.
pub type UsersServiceProvider = Provider<UsersService>;

/// Registers the account service selected by the host.
#[derive(Debug, Default)]
pub struct Provider<S>(PhantomData<S>);

impl<R: UsersRepository + Default, I: InvitationRepository + Default> ServiceProvider for Provider<Service<R, I>> {
    fn config(&self, config: &mut Config, _: &Env) {
        ListUsers::PERMISSION.register(config);
        InviteUsers::PERMISSION.register(config);
    }

    fn register(&self, app: &mut Registrar) {
        app.instance(register_user::Action::<R>::default());
        app.instance(accept_invitation::Action::<I>::default());
        app.instance(list_users::Action::<R>::default());
        app.instance(issue_invitation::Action::<R, I>::default());
        app.instance(cancel_invitation::Action::<I>::default());
        app.instance(resend_invitation::Action::<I>::default());
        app.instance(Service::<R, I>::default());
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
                    InvitationAcceptances::<accept_invitation::Action<I>>::store,
                )
                .middleware(EncryptCookies::default())
                .middleware(StartSession)
                .middleware(GuestAttemptLimit::INVITATION_ACCEPTANCE);

            route
                .post("/register", Registrations::<register_user::Action<R>>::store)
                .middleware(EncryptCookies::default())
                .middleware(StartSession)
                .middleware(GuestAttemptLimit::REGISTRATION);

            route
                .post("/invitations", Invitations::<issue_invitation::Action<R, I>>::store)
                .middleware(EncryptCookies::default())
                .middleware(StartSession)
                .middleware(PreventRequestForgery::new());

            route
                .post(
                    "/invitations/{invitation}/resend",
                    InvitationResends::<resend_invitation::Action<I>>::store,
                )
                .middleware(EncryptCookies::default())
                .middleware(StartSession)
                .middleware(PreventRequestForgery::new());

            route
                .delete(
                    "/invitations/{invitation}",
                    Invitations::<cancel_invitation::Action<I>>::destroy,
                )
                .middleware(EncryptCookies::default())
                .middleware(StartSession)
                .middleware(PreventRequestForgery::new());

            route
                .get("/users", Users::<list_users::Action<R>>::index)
                .middleware(EncryptCookies::default())
                .middleware(StartSession);
        });
    }
}
