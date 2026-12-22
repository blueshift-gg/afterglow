use afterglow_aggregator::{
    epoch::{ChainView, EpochClock},
    registry,
    rpc::RpcClient,
    stakes,
};
use afterglow_core::registry::registry_hash;
use mockito::{Matcher, Server, ServerGuard};
use serde_json::json;
use sqlx::PgPool;

const GENESIS: [u8; 32] = [9; 32];

fn b58(b: u8) -> String {
    bs58::encode([b; 32]).into_string()
}

fn chain_view() -> ChainView {
    ChainView::new(EpochClock::new(
        solana_epoch_schedule::EpochSchedule::without_warmup(),
    ))
}

async fn mock_method(
    server: &mut ServerGuard,
    method: &str,
    result: serde_json::Value,
) -> mockito::Mock {
    server
        .mock("POST", "/")
        .match_body(Matcher::PartialJson(json!({ "method": method })))
        .with_header("content-type", "application/json")
        .with_body(json!({"jsonrpc":"2.0","id":1,"result":result}).to_string())
        .create_async()
        .await
}

fn epoch_info(epoch: u64) -> serde_json::Value {
    json!({"epoch": epoch, "absoluteSlot": epoch * 432_000 + 5, "slotIndex": 5, "slotsInEpoch": 432_000})
}

fn vote_accounts() -> serde_json::Value {
    json!({
        "current": [
            {"nodePubkey": b58(1), "activatedStake": 100u64, "votePubkey": "x"},
            {"nodePubkey": b58(1), "activatedStake": 50u64, "votePubkey": "y"},
            {"nodePubkey": b58(2), "activatedStake": 200u64, "votePubkey": "z"},
        ],
        "delinquent": [
            {"nodePubkey": b58(3), "activatedStake": 7u64, "votePubkey": "w"},
        ],
    })
}

async fn reg(db: &PgPool, id: u8, tag: u8) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO registrations (identity, mldsa44_public_key, message, identity_signature, timestamp)
         VALUES ($1, $2, $3, $4, 1) RETURNING id",
    )
    .bind(vec![id; 32])
    .bind(vec![tag; 1312])
    .bind(format!("msg-{id}-{tag}"))
    .bind(vec![tag; 64])
    .fetch_one(db)
    .await
    .unwrap()
}

async fn count(db: &PgPool, table: &str) -> i64 {
    let sql: &'static str = match table {
        "epochs" => "SELECT count(*) FROM epochs",
        "epoch_stakes" => "SELECT count(*) FROM epoch_stakes",
        "registry_entries" => "SELECT count(*) FROM registry_entries",
        _ => panic!("unknown table"),
    };
    sqlx::query_scalar(sql).fetch_one(db).await.unwrap()
}

#[tokio::test]
async fn rpc_sums_stake_by_node() {
    let mut s = Server::new_async().await;
    let _m = mock_method(&mut s, "getVoteAccounts", vote_accounts()).await;
    let rpc = RpcClient::new(s.url());
    let (map, total) = rpc.get_stakes_by_identity().await.unwrap();
    assert_eq!(map.len(), 3);
    assert_eq!(map[&[1u8; 32]], 150);
    assert_eq!(map[&[2u8; 32]], 200);
    assert_eq!(map[&[3u8; 32]], 7);
    assert_eq!(total, 357);
}

#[tokio::test]
async fn rpc_error_and_overflow_are_errors() {
    let mut s = Server::new_async().await;
    let _m = s
        .mock("POST", "/")
        .with_body(r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32005,"message":"boom"}}"#)
        .create_async()
        .await;
    let rpc = RpcClient::new(s.url());
    assert!(rpc.get_epoch_info().await.is_err());

    let mut s = Server::new_async().await;
    let big =
        json!({"current":[{"nodePubkey": b58(1), "activatedStake": u64::MAX}],"delinquent":[]});
    let _m = mock_method(&mut s, "getVoteAccounts", big).await;
    let rpc = RpcClient::new(s.url());
    assert!(rpc.get_stakes_by_identity().await.is_err());
}

#[tokio::test]
async fn rpc_genesis_and_schedule() {
    let mut s = Server::new_async().await;
    let _g = mock_method(&mut s, "getGenesisHash", json!(b58(9))).await;
    let _e = mock_method(
        &mut s,
        "getEpochSchedule",
        json!({"slotsPerEpoch":432000,"leaderScheduleSlotOffset":432000,"warmup":false,"firstNormalEpoch":0,"firstNormalSlot":0}),
    )
    .await;
    let rpc = RpcClient::new(s.url());
    assert_eq!(rpc.get_genesis_hash().await.unwrap(), GENESIS);
    assert_eq!(
        rpc.get_epoch_schedule().await.unwrap().slots_per_epoch,
        432_000
    );
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn snapshot_creates_epoch_and_sorted_registry(db: PgPool) {
    // register out of identity order; 3 is delinquent-staked, 4 is registered but unstaked
    let r3 = reg(&db, 3, 3).await;
    let r2 = reg(&db, 2, 2).await;
    let _r4 = reg(&db, 4, 4).await;
    let _unreg = 0; // identity 1 is staked but unregistered
    let mut s = Server::new_async().await;
    let _m1 = mock_method(&mut s, "getEpochInfo", epoch_info(5)).await;
    let _m2 = mock_method(&mut s, "getVoteAccounts", vote_accounts()).await;
    let rpc = RpcClient::new(s.url());
    let chain = chain_view();

    let got = stakes::snapshot_current(&db, &rpc, &chain, &GENESIS)
        .await
        .unwrap();
    assert_eq!(got, Some(5));
    assert_eq!(chain.current(), Some(5));

    let total: i64 = sqlx::query_scalar("SELECT total_stake FROM epochs WHERE epoch = 5")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(total, 357);
    assert_eq!(count(&db, "epoch_stakes").await, 3);

    let loaded = registry::load(&db, 5).await.unwrap();
    assert_eq!(loaded.len(), 2);
    assert_eq!(loaded[0].0.identity, [2; 32]);
    assert_eq!(loaded[0].0.stake, 200);
    assert_eq!(loaded[0].0.index, 0);
    assert_eq!(loaded[0].1, r2);
    assert_eq!(loaded[1].0.identity, [3; 32]);
    assert_eq!(loaded[1].0.stake, 7);
    assert_eq!(loaded[1].0.index, 1);
    assert_eq!(loaded[1].1, r3);
    assert_eq!(loaded[0].0.mldsa44_public_key.len(), 1312);

    let entries: Vec<_> = loaded.into_iter().map(|(e, _)| e).collect();
    let last: Vec<u8> = sqlx::query_scalar(
        "SELECT hash_after FROM registry_entries WHERE epoch = 5 ORDER BY idx DESC LIMIT 1",
    )
    .fetch_one(&db)
    .await
    .unwrap();
    assert_eq!(last, registry_hash(&GENESIS, 5, &entries).to_vec());

    let mut tx = db.begin().await.unwrap();
    assert_eq!(
        registry::lookup(&mut tx, 5, r3).await.unwrap(),
        Some((1, 7))
    );
    assert_eq!(registry::lookup(&mut tx, 5, 9999).await.unwrap(), None);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn snapshot_is_once_per_epoch(db: PgPool) {
    reg(&db, 2, 2).await;
    let mut s = Server::new_async().await;
    let _m1 = mock_method(&mut s, "getEpochInfo", epoch_info(5)).await;
    let _m2 = mock_method(&mut s, "getVoteAccounts", vote_accounts()).await;
    let rpc = RpcClient::new(s.url());
    let chain = chain_view();
    assert_eq!(
        stakes::snapshot_current(&db, &rpc, &chain, &GENESIS)
            .await
            .unwrap(),
        Some(5)
    );
    let (e, st, r) = (
        count(&db, "epochs").await,
        count(&db, "epoch_stakes").await,
        count(&db, "registry_entries").await,
    );
    assert_eq!(
        stakes::snapshot_current(&db, &rpc, &chain, &GENESIS)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        (e, st, r),
        (
            count(&db, "epochs").await,
            count(&db, "epoch_stakes").await,
            count(&db, "registry_entries").await
        )
    );
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn epoch_changed_during_fetch_is_discarded(db: PgPool) {
    reg(&db, 2, 2).await;
    let mut s = Server::new_async().await;
    let _a = s
        .mock("POST", "/")
        .match_body(Matcher::PartialJson(json!({"method":"getEpochInfo"})))
        .with_body(json!({"jsonrpc":"2.0","id":1,"result":epoch_info(5)}).to_string())
        .expect(1)
        .create_async()
        .await;
    let _b = s
        .mock("POST", "/")
        .match_body(Matcher::PartialJson(json!({"method":"getEpochInfo"})))
        .with_body(json!({"jsonrpc":"2.0","id":1,"result":epoch_info(6)}).to_string())
        .expect(1)
        .create_async()
        .await;
    let _m2 = mock_method(&mut s, "getVoteAccounts", vote_accounts()).await;
    let rpc = RpcClient::new(s.url());
    let chain = chain_view();
    assert_eq!(
        stakes::snapshot_current(&db, &rpc, &chain, &GENESIS)
            .await
            .unwrap(),
        None
    );
    assert_eq!(count(&db, "epochs").await, 0);
    assert_eq!(count(&db, "registry_entries").await, 0);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn latest_registration_wins(db: PgPool) {
    let _old = reg(&db, 2, 1).await;
    let new = reg(&db, 2, 2).await;
    let mut s = Server::new_async().await;
    let _m1 = mock_method(&mut s, "getEpochInfo", epoch_info(5)).await;
    let _m2 = mock_method(&mut s, "getVoteAccounts", vote_accounts()).await;
    let rpc = RpcClient::new(s.url());
    let chain = chain_view();
    stakes::snapshot_current(&db, &rpc, &chain, &GENESIS)
        .await
        .unwrap();
    let loaded = registry::load(&db, 5).await.unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].1, new);
    assert_eq!(loaded[0].0.mldsa44_public_key, vec![2u8; 1312]);
}
