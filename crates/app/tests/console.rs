//! Operator-visible commands from the workspace entry point.

use std::{error::Error, path::Path, process::Command};

/// The deployed scheduler discovers invitation delivery once every minute.
#[test]
fn the_cli_lists_invitation_delivery_every_minute() -> Result<(), Box<dyn Error>> {
    let output = Command::new(env!("CARGO_BIN_EXE_app"))
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
        .args(["schedule:list", "--json"])
        .output()?;

    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));

    let tasks: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout)?;

    let expressions: Vec<_> = tasks
        .iter()
        .filter(|task| task["command"] == "Deliver account invitations")
        .map(|task| &task["expression"])
        .collect();

    assert_eq!(expressions, ["* * * * *"]);

    Ok(())
}
