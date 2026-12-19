"""Typecheck each crate's ordinary sibling, then require each specific privacy error."""

import json
import subprocess
import sys

ROLE_PROBES = {
    "actor": ("E0624", "new"),
    "account": ("E0616", "user"),
    "snapshot": ("E0451", "UserPermissions"),
    "identity": ("E0616", "id"),
    "permissions": ("E0616", "permissions"),
    "issue": ("E0624", "issue"),
    "target": ("E0616", "approved"),
    "principal": ("E0616", "0"),
    "verified_account": ("E0603", "VerifiedAccount"),
    "verify": ("E0624", "verified"),
    "install": ("E0624", "run"),
    "task_local": ("E0603", "CURRENT_REQUEST"),
    "current": ("E0624", "current"),
    "read_actor": ("E0616", "scope"),
    "replace_actor": ("E0616", "scope"),
    "read_permit": ("E0616", "scope"),
    "replace_permit": ("E0616", "scope"),
}

TENANCY_PROBES = {
    "operator": ("E0451", "ProvisionRequest"),
    "forge": ("E0451", "TenantTransaction"),
    "commit": ("E0505", "tx"),
    "replace": ("E0616", "tx"),
    "reuse": ("E0382", "request"),
}

USER_PROBES = {
    "password": ("E0603", "update_password"),
    "token": ("E0603", "update_remember_token"),
    "provider": ("E0603", "SessionUserProvider"),
    "record": ("E0603", "AuthUserRow"),
    "login": ("E0603", "find_login_user"),
}


def matches(error, code, symbol, package):
    """Require the primary diagnostic to point to the sibling, not a dependency."""
    sibling = "src/permit_privacy.rs" if package == "roles" else "src/repository/permit_privacy.rs"
    return (
        error["code"] is not None
        and error["code"]["code"] == code
        and f"`{symbol}`" in error["message"]
        and any(
            span["is_primary"] and span["file_name"].endswith(sibling)
            for span in error["spans"]
        )
    )


def compile_sibling(package, probes, probe):
    """Pass flags only to the selected library, keeping dependencies and features identical."""
    values = ", ".join(f'"{name}"' for name in ["control", *probes])

    result = subprocess.run(
        [
            "cargo", "rustc", "--locked", "-p", package, "--lib",
            "--profile", "check", "--message-format=json", "--",
            "--cfg", "permit_privacy",
            "--check-cfg", f"cfg(probe, values({values}))",
            "--cfg", f'probe="{probe}"',
        ],
        check=False,
        capture_output=True,
        text=True,
    )

    if result.returncode == 0:
        if probe == "control":
            return

        sys.exit(f"A sibling in {package} compiled the forbidden {probe} operation.")

    errors = [
        event["message"]
        for event in map(json.loads, result.stdout.splitlines())
        if event["reason"] == "compiler-message" and event["message"]["level"] == "error"
    ]

    if probe in probes and len(errors) == 1 and matches(errors[0], *probes[probe], package):
        return

    for error in errors:
        print(error["rendered"], file=sys.stderr)

    sys.exit(f"{result.stderr}Privacy check failed for {package}/{probe}, expected {probes.get(probe, 'success')}")


for package, probes in [("roles", ROLE_PROBES), ("users", USER_PROBES), ("tenancy", TENANCY_PROBES)]:
    compile_sibling(package, probes, "control")
    for name in probes:
        compile_sibling(package, probes, name)
    print(f"The {package} control passed and {len(probes)} forbidden operations were rejected.")
