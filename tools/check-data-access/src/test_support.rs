//! Shared by the Cargo dependency check and Dylint's fixture query exception.

use std::path::Path;

/// Identify fixture packages by workspace-relative directory, independent of Cargo aliases.
pub(crate) fn is_fixture_package(package: &Path) -> bool {
    package == Path::new("tests/postgres")
        || (package.ends_with("test-support") && package.parent().and_then(Path::parent) == Some(Path::new("crates")))
}
