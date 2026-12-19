//! Type checks for executing `SQLx`-checked statements on Laravel's transaction.

use laravel::db::Json;
use laravel::time::Timestamp;
use sqlx::types::time::PrimitiveDateTime;

/// `SQLx`'s parameter type for a value bound by Laravel.
pub trait Parameter {
    /// The Rust type `SQLx` checks against PostgreSQL's parameter type.
    type Sqlx;
}

impl<T: Parameter + ?Sized> Parameter for &T {
    type Sqlx = T::Sqlx;
}

impl<T: Parameter> Parameter for Option<T> {
    type Sqlx = T::Sqlx;
}

impl<T> Parameter for Json<T> {
    type Sqlx = sqlx::types::JsonValue;
}

/// Declares equivalent bindings for the two drivers.
macro_rules! parameters {
    ($($app:ty => $sqlx:ty),* $(,)?) => { $(impl Parameter for $app { type Sqlx = $sqlx; })* };
}

parameters!(str => String, String => String, [u8] => Vec<u8>, Vec<u8> => Vec<u8>,
    i64 => i64, bool => bool, Timestamp => PrimitiveDateTime);

/// Supplies a typed placeholder only inside the compile-time `SQLx` check.
pub fn parameter<T: Parameter + ?Sized>(_: &T) -> Option<T::Sqlx> {
    None
}

/// A Laravel field that decodes the given `SQLx` column type.
pub trait Column<S> {}

impl Column<String> for String {}
impl Column<String> for laravel::auth::RememberToken {}
impl Column<String> for laravel::hash::PasswordHash {}
impl Column<bool> for bool {}
impl Column<i32> for i32 {}
impl Column<i64> for i64 {}
impl Column<Vec<u8>> for Vec<u8> {}
impl Column<PrimitiveDateTime> for Timestamp {}
impl<T> Column<sqlx::types::JsonValue> for Json<T> {}
impl<T: Column<String>> Column<sqlx::types::JsonValue> for Vec<T> {}
impl<T: Column<S>, S> Column<Option<S>> for Option<T> {}

/// Requires a projected field to match `SQLx`'s column type and nullability.
pub fn column<T: Column<S>, S>(_: &T, _: &S) {}

/// Requires a scalar projection to match the single column described by `SQLx`.
pub fn scalar<T: Column<S>, S>(_: impl Future<Output = sqlx::Result<S>>) {}

/// Checks a repository SQL file with `SQLx` and executes it on the supplied Laravel transaction.
/// Only Laravel binds and executes at runtime. The `SQLx` macros consume the same SQL and
/// argument types at compile time, including when using the workspace's offline metadata.
#[macro_export]
macro_rules! query_file {
    ($tx:expr, $file:literal $(, $arg:expr)* ; $method:ident { $($field:ident : $ty:ty $(= $alias:literal)?),+ $(,)? }) => {{
        #[derive(::laravel::db::FromRow)]
        struct Record {
            $( $(#[db(rename = $alias)])? $field: $ty, )+
        }
        $crate::query_file!($tx, $file $(, $arg)* ; $method Record { $($field),+ })
    }};
    ($tx:expr, $file:literal $(, $arg:expr)* ; $method:ident $record:ident { $($field:ident),+ $(,)? }) => {{
        if false {
            let _ = ::sqlx::query_file!($file, $($crate::database::checked::parameter(&$arg)),*)
                .map(|actual| {
                    let _ = |expected: &$record| {
                        let $record { $($field: _),+ } = expected;
                        $( $crate::database::checked::column(&expected.$field, &actual.$field); )+
                    };
                });
        }
        $tx.query(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/", $file)))
            $(.bind($arg))*.$method::<$record>()
    }};
    ($tx:expr, $file:literal $(, $arg:expr)* ; $method:ident <$ty:ty>) => {{
        if false {
            let checked = ::sqlx::query_file_scalar!($file, $($crate::database::checked::parameter(&$arg)),*);
            let _ = |pool: &::sqlx::PgPool| $crate::database::checked::scalar::<$ty, _>(checked.fetch_one(pool));
        }
        $tx.query(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/", $file)))
            $(.bind($arg))*.$method::<$ty>()
    }};
    ($tx:expr, $file:literal $(, $arg:expr)* $(,)?) => {{
        if false {
            let _ = ::sqlx::query_file!($file, $($crate::database::checked::parameter(&$arg)),*);
        }
        $tx.query(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/", $file)))
            $(.bind($arg))*.statement()
    }};
}
