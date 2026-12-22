use sqlx::PgPool;

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn migrations_apply(pool: PgPool) {
    sqlx::query(
        "INSERT INTO registrations (identity, mldsa44_public_key, message, identity_signature, timestamp)
         VALUES ('\\x01', '\\x02', 'm', '\\x03', 1)",
    )
    .execute(&pool)
    .await
    .unwrap();
    let ins = "INSERT INTO attestations (identity, registration_id, slot, epoch, block_id, bank_hash, signature, sig_sha256)
               VALUES ('\\x01', 1, 5, 0, '\\x0a', '\\x0b', '\\x0c', '\\x0d')";
    sqlx::query(ins).execute(&pool).await.unwrap();
    let err = sqlx::query(ins).execute(&pool).await.unwrap_err();
    let db = err.as_database_error().expect("database error");
    assert!(db.is_unique_violation(), "{db}");
}
