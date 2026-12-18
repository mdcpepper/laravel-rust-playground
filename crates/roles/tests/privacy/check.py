"""Typecheck a normal roles sibling, then require each specific privacy error."""

import json
import subprocess
import sys


PROBES = {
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


def matches(error, code, symbol):
    """Require the primary diagnostic to point to the sibling, not a dependency."""
    return (
        error["code"] is not None
        and error["code"]["code"] == code
        and f"`{symbol}`" in error["message"]
        and any(
            span["is_primary"] and span["file_name"].endswith("tests/privacy/sibling.rs")
            for span in error["spans"]
        )
    )


def compile_sibling(probe):
    """Pass flags only to the roles library, keeping dependencies and features identical."""
    values = ", ".join(f'"{name}"' for name in ["control", *PROBES])
    result = subprocess.run(
        [
            "cargo", "rustc", "--locked", "-p", "roles", "--lib",
            "--profile", "check", "--message-format=json", "--",
            "--cfg", "permit_privacy",
            "--check-cfg", f"cfg(probe, values({values}))",
            "--cfg", f'probe="{probe}"',
        ],
        capture_output=True,
        text=True,
    )
    if result.returncode == 0:
        if probe == "control":
            return
        sys.exit(f"Permit privacy check failed. A sibling compiled the forbidden {probe} operation.")

    errors = [
        event["message"]
        for event in map(json.loads, result.stdout.splitlines())
        if event["reason"] == "compiler-message" and event["message"]["level"] == "error"
    ]
    if probe in PROBES and len(errors) == 1 and matches(errors[0], *PROBES[probe]):
        return

    for error in errors:
        print(error["rendered"], file=sys.stderr)
    sys.exit(f"{result.stderr}Permit privacy check failed for {probe}, expected {PROBES.get(probe, 'success')}")


compile_sibling("control")
for name in PROBES:
    compile_sibling(name)
print(f"Permit privacy control passed and {len(PROBES)} forbidden operations were rejected.")
