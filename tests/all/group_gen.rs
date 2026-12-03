//! The group generation (`vlpds::space::repo::GroupGuard`): an account's
//! `sV` row, which a guarded space op checks on the account's repo worker
//! and moves in its own entry, so a group's write checks (made in the
//! handler against a snapshot) hold for the state the op commits on. Ops
//! are driven straight at the worker (`submit_space_for_test`); no handler
//! sends a guard yet.

use crate::common::*;
use bytes::Bytes;
use std::time::Duration;
use vlpds::space::repo::{GroupGuard, SpaceAck, SpaceOp, SpaceWrite};
use vlpds::space::rows::SpaceRow;
use vlpds::worker::WorkerMsg;
use vlpds::xrpc::space::{group_gen, submit_space_for_test, GROUP_CHANGED};

const COLL: &str = "com.example.post";

async fn spawn() -> TestServer {
    TestServer::spawn_with(|c| c.spaces = true).await
}

fn space(did: &str) -> String {
    format!("at:space/{did}/com.example.group/main")
}

fn create(rkey: &str, n: u8) -> SpaceOp {
    let bytes = Bytes::from(vec![0xa1, 0x61, 0x61, n]);
    let cid = Cid::dag_cbor(&bytes);
    SpaceOp::Write {
        writes: vec![SpaceWrite::Create { collection: COLL.into(), rkey: rkey.into(), cid, bytes, blobs: Vec::new() }],
    }
}

fn delete(rkey: &str) -> SpaceOp {
    SpaceOp::Write {
        writes: vec![SpaceWrite::Delete { collection: COLL.into(), rkey: rkey.into(), must_exist: false }],
    }
}

fn guard(expect: u64, bump: bool) -> Option<GroupGuard> {
    Some(GroupGuard { expect, bump })
}

/// An op's answer; a refusal as (status, error, message).
type Answer = Result<SpaceAck, (u16, String, String)>;

async fn submit(s: &TestServer, did: &str, op: SpaceOp, g: Option<GroupGuard>) -> Answer {
    submit_space_for_test(&s.app, did, &space(did), op, g).await.map_err(|e| (e.status.as_u16(), e.error, e.message))
}

fn stale(r: &Answer) -> bool {
    matches!(r, Err((503, e, _)) if e == GROUP_CHANGED)
}

/// The committed generation, as a handler reads it.
async fn gen(s: &TestServer, did: &str) -> u64 {
    group_gen(&s.app, did).await.map_err(|e| e.message).unwrap()
}

/// The `sV` row as stored (None: absent).
async fn row(s: &TestServer, did: &str) -> Option<Bytes> {
    let p = s.app.partition(did).ok().expect("local partition");
    p.db.get(vlpds::state::space_group_gen_key(did)).await.unwrap()
}

/// An account and its space, created unguarded.
async fn group(s: &TestServer) -> String {
    let did = s.create_account("grp").await.did;
    let row = SpaceRow::defaults(&space(&did), "2026-12-01T00:00:00.000Z");
    let r = submit(s, &did, SpaceOp::CreateSpace { row }, None).await;
    assert!(matches!(r, Ok(SpaceAck::Created)), "{r:?}");
    did
}

/// Drops the account's repo (and with it the worker's space state) from
/// its worker's cache, so the next op reads everything from the store.
async fn evict(s: &TestServer, did: &str) {
    let w = s.app.workers.route(did);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        w.send(WorkerMsg::SetCacheBytes(1)).unwrap();
        let (reply, rx) = tokio::sync::oneshot::channel();
        w.send(WorkerMsg::CacheInfo { did: did.into(), reply }).unwrap();
        if rx.await.unwrap().is_none() {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "repo never evicted");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // unlimited again
    w.send(WorkerMsg::SetCacheBytes(0)).unwrap();
}

#[tokio::test]
async fn guarded_ops_check_and_move_the_generation() {
    let s = spawn().await;
    let did = group(&s).await;
    // absent is 0, and unguarded ops (createSpace above) never write it
    assert_eq!(gen(&s, &did).await, 0);
    assert_eq!(row(&s, &did).await, None);

    // a bump moves it in the op's entry
    let r = submit(&s, &did, create("a", 1), guard(0, true)).await;
    assert!(matches!(r, Ok(SpaceAck::Write { rev: Some(_), .. })), "{r:?}");
    assert_eq!(gen(&s, &did).await, 1);
    assert_eq!(row(&s, &did).await.as_deref(), Some(&1u64.to_be_bytes()[..]));

    // durable: a worker that reads it again from the store refuses the old
    // generation, and the refused op wrote nothing (its record is free)
    evict(&s, &did).await;
    let r = submit(&s, &did, create("b", 1), guard(0, true)).await;
    assert!(stale(&r), "{r:?}");
    assert_eq!(gen(&s, &did).await, 1);
    let r = submit(&s, &did, create("b", 2), guard(1, false)).await;
    assert!(matches!(r, Ok(SpaceAck::Write { rev: Some(_), .. })), "the stale op left no record: {r:?}");
    // without bump it stays
    assert_eq!(gen(&s, &did).await, 1);

    // unguarded ops neither check nor move it
    let r = submit(&s, &did, create("c", 1), None).await;
    assert!(r.is_ok(), "{r:?}");
    let r = submit(&s, &did, SpaceOp::RemoveWriter { writer: "did:plc:nobody".into() }, None).await;
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(gen(&s, &did).await, 1);

    // an op that writes nothing (a delete of a missing record) doesn't bump
    let r = submit(&s, &did, delete("missing"), guard(1, true)).await;
    assert!(matches!(r, Ok(SpaceAck::Write { rev: None, .. })), "{r:?}");
    assert_eq!(gen(&s, &did).await, 1);
    // nor does a refused one
    let r = submit(&s, &did, create("a", 9), guard(1, true)).await;
    assert!(matches!(&r, Err((400, e, _)) if e == "RecordAlreadyExists"), "{r:?}");
    assert_eq!(gen(&s, &did).await, 1);

    // a host op bumps as a write does
    let r =
        submit(&s, &did, SpaceOp::UpdateSpace { policy: vlpds::space::rows::Policy::Personal }, guard(1, true)).await;
    assert!(matches!(r, Ok(SpaceAck::Host)), "{r:?}");
    assert_eq!(gen(&s, &did).await, 2);
    let r = submit(&s, &did, delete("a"), guard(2, true)).await;
    assert!(matches!(r, Ok(SpaceAck::Write { rev: Some(_), .. })), "{r:?}");
    assert_eq!(gen(&s, &did).await, 3);

    // the account's deletion sweeps it with its other Spaces rows
    s.xrpc.post("com.atproto.admin.deleteAccount", &json!({"did": did}), &Auth::Admin).await.ok();
    assert_eq!(row(&s, &did).await, None);
}

/// Ops queued together with one expected generation: the worker orders
/// them, and the first moves the generation the others then miss.
#[tokio::test]
async fn concurrent_guarded_ops_one_wins() {
    let s = spawn().await;
    let did = group(&s).await;
    for round in 0..8u64 {
        let ops = (0..4u8).map(|i| submit(&s, &did, create(&format!("r{round}-{i}"), i), guard(round, true)));
        let results = futures::future::join_all(ops).await;
        let won = results.iter().filter(|r| r.is_ok()).count();
        assert_eq!(won, 1, "round {round}: {results:?}");
        assert!(results.iter().all(|r| r.is_ok() || stale(r)), "{results:?}");
        assert_eq!(gen(&s, &did).await, round + 1);
    }
}
