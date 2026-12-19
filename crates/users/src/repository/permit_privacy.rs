//! Compiled beside authentication storage by `just check-permit-privacy` without `cfg(test)`.

use laravel::{auth::Authenticatable, container::Registrar, str::Ulid};

use crate::User;

use super::authentication;

/// A sibling can register the guard and identify its account. Referring to a
/// writer by name must fail regardless of whether it accepts an ID or a user.
#[expect(dead_code, reason = "Only typechecked by the privacy check")]
fn sibling(app: &mut Registrar, user: &User) {
    authentication::session::register_session_provider(app);
    let _: Ulid = user.auth_id();

    #[cfg(probe = "password")]
    let _ = authentication::update_password;

    #[cfg(probe = "token")]
    let _ = authentication::update_remember_token;

    #[cfg(probe = "provider")]
    let _ = std::any::TypeId::of::<authentication::session::SessionUserProvider>();

    #[cfg(probe = "record")]
    let _ = std::any::TypeId::of::<authentication::AuthUserRow>();

    #[cfg(probe = "login")]
    let _ = authentication::find_login_user;
}
