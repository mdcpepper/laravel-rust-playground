use laravel::db::AnyTransaction;

/// Populates all four membership combinations immediately before directory cutover.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.query(
        "INSERT INTO users (id) VALUES
             ('01ARZ3NDEKTSV4RRFFQ69G5FA0'), ('01ARZ3NDEKTSV4RRFFQ69G5FA1'),
             ('01ARZ3NDEKTSV4RRFFQ69G5FA2'), ('01ARZ3NDEKTSV4RRFFQ69G5FA3');
         INSERT INTO user_roles (user_id, role) VALUES
             ('01ARZ3NDEKTSV4RRFFQ69G5FA1', 'staff'),
             ('01ARZ3NDEKTSV4RRFFQ69G5FA2', 'manager'),
             ('01ARZ3NDEKTSV4RRFFQ69G5FA3', 'staff'),
             ('01ARZ3NDEKTSV4RRFFQ69G5FA3', 'manager')",
    )
    .unprepared()
    .await?;
    Ok(())
}
