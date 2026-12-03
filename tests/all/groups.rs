//! Atmosphere Groups (`--groups`, src/groups): group accounts, their meta
//! and members spaces under `org.atgrp.policy`, and access by role.
use crate::common::spaces::{space_uri, SpaceClient};
use crate::common::*;

async fn spawn() -> TestServer {
    TestServer::spawn_with(|c| {
        c.spaces = true;
        c.groups = true;
    })
    .await
}

const MEMBERS: &str = "org.atgrp.members";
const META: &str = "org.atgrp.meta";
/// Reads any group's members and meta spaces.
const READER: &str = "space:org.atgrp.members?authority=*&action=read space:org.atgrp.meta?authority=*&action=read";

fn handle(prefix: &str) -> String {
    format!("{}.{HANDLE_DOMAIN}", unique_name(prefix))
}

async fn create_group(s: &TestServer, founder: &str, extra: J) -> Resp {
    let mut body = json!({"handle": handle("grp"), "founder": founder});
    body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    s.xrpc.post("vlpds.admin.createGroup", &body, &Auth::Admin).await
}

/// The group's records in one of its spaces, read with `who`'s credential:
/// `(collection/rkey, value)`.
async fn records(
    s: &TestServer,
    who: &SpaceClient,
    group: &str,
    space_type: &str,
) -> Result<Vec<(String, J)>, Box<Resp>> {
    let space = space_uri(group, space_type, "self");
    let token = who.delegation_token(&space).await.ok()["token"].as_str().unwrap().to_string();
    let r = who.exchange(&s.url, &space, &token).await;
    if !r.is_ok() {
        return Err(Box::new(r));
    }
    let cred = r.json["credential"].as_str().unwrap().to_string();
    let q = [("space", space.as_str()), ("repo", group)];
    let out = who.signed_get(&s.url, "com.atproto.space.listRecords", &q, &cred, group).await.ok();
    Ok(out["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (format!("{}/{}", r["collection"].as_str().unwrap(), r["rkey"].as_str().unwrap()), r["value"].clone()))
        .collect())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_server_says_it_hosts_groups() {
    let s = spawn().await;
    let d = s.xrpc.get("com.atproto.server.describeServer", &[], &Auth::None).await.ok();
    assert_eq!(d["vlpds"]["groups"], true);
    let doc: J = s.xrpc.http.get(format!("{}/.well-known/did.json", s.url)).send().await.unwrap().json().await.unwrap();
    let ids: Vec<&str> = doc["service"].as_array().unwrap().iter().map(|x| x["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["#atproto_pds", "#atgrp"]);
    assert_eq!(doc["service"][1]["type"], "AtgrpGroupHost");

    let off = TestServer::spawn_with(|c| c.spaces = true).await;
    let d = off.xrpc.get("com.atproto.server.describeServer", &[], &Auth::None).await.ok();
    assert!(d["vlpds"].get("groups").is_none());
    let doc: J =
        off.xrpc.http.get(format!("{}/.well-known/did.json", off.url)).send().await.unwrap().json().await.unwrap();
    assert_eq!(doc["service"].as_array().unwrap().len(), 1);
    assert!(!create_group(&off, "did:plc:someone", json!({})).await.is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn groups_need_spaces() {
    let c = vlpds::server::Config { groups: true, ..Default::default() };
    let Err(e) = vlpds::server::build(c).await else { panic!("refused") };
    assert!(e.to_string().contains("--spaces"), "{e}");
}

/// vivarium "createGroup": meta (about, config, published policy) and
/// members (admin and member roles, the founder's membership, published
/// policy), a public declaration.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_operator_makes_a_group_its_founder_reads() {
    let s = spawn().await;
    let founder = SpaceClient::new(&s, "gfounder", READER).await;
    let stranger = SpaceClient::new(&s, "gstranger", READER).await;
    let g = create_group(&s, &founder.did, json!({"displayName": "Garden Club", "joinPolicy": "open"})).await.ok();
    let group = g["did"].as_str().unwrap().to_string();

    let members = records(&s, &founder, &group, MEMBERS).await.expect("the founder reads members");
    let paths: Vec<&str> = members.iter().map(|(p, _)| p.as_str()).collect();
    let membership = format!("org.atgrp.membership/{}", founder.did);
    for want in ["org.atgrp.role/admin", "org.atgrp.role/member", "com.atproto.space.policy/self", &membership] {
        assert!(paths.contains(&want), "{want} in {paths:?}");
    }
    let rec = |p: &str| members.iter().find(|(x, _)| x == p).unwrap().1.clone();
    assert_eq!(rec(&membership)["roles"], json!(["admin", "member"]));
    assert_eq!(rec("org.atgrp.role/member")["default"], true);
    assert_eq!(rec("org.atgrp.role/admin")["canAssign"], json!(["*"]));
    let policy = rec("com.atproto.space.policy/self")["policy"].clone();
    assert_eq!(policy["$type"], "org.atgrp.policy");
    assert_eq!(policy["grants"][0], json!({"role": "admin", "read": true, "write": true}));

    let meta = records(&s, &founder, &group, META).await.expect("the founder reads meta");
    let about = meta.iter().find(|(p, _)| p == "org.atgrp.about/self").unwrap();
    assert_eq!(about.1["displayName"], "Garden Club");
    let config = meta.iter().find(|(p, _)| p == "org.atgrp.config/self").unwrap();
    assert_eq!(config.1["joinPolicy"], "open");

    // a stranger holds no role: members is closed (answered as though it
    // didn't exist, as every refused credential is), meta is public
    records(&s, &stranger, &group, MEMBERS).await.expect_err("refused").err(400, "SpaceNotFound");
    assert!(records(&s, &stranger, &group, META).await.is_ok());

    // discovery: the public declaration
    s.get_record(&group, "org.atgrp.declaration", "self").await.ok();

    // audited as the operator's
    let log = s.xrpc.get("vlpds.admin.getAuditLog", &[], &Auth::Admin).await.ok();
    let e = log["entries"].as_array().unwrap().iter().find(|e| e["action"] == "group.create").unwrap().clone();
    assert_eq!(e["subject"]["did"], json!(group));
    assert_eq!(e["detail"]["founder"], json!(founder.did));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_private_group_is_not_declared_and_its_meta_is_closed() {
    let s = spawn().await;
    let founder = SpaceClient::new(&s, "gpfounder", READER).await;
    let stranger = SpaceClient::new(&s, "gpstranger", READER).await;
    let g = create_group(&s, &founder.did, json!({"publicRead": false})).await.ok();
    let group = g["did"].as_str().unwrap();
    assert!(records(&s, &founder, group, META).await.is_ok());
    records(&s, &stranger, group, META).await.expect_err("refused").err(400, "SpaceNotFound");
    assert!(!s.get_record(group, "org.atgrp.declaration", "self").await.is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_has_no_credentials() {
    let s = spawn().await;
    let founder = s.create_account("gcfounder").await;
    let g = create_group(&s, &founder.did, json!({})).await.ok();
    let (group, handle) = (g["did"].as_str().unwrap(), g["handle"].as_str().unwrap());
    s.create_session(handle, "").await.err_status(401);
    s.create_session(group, "anything").await.err_status(401);
    let body = json!({"did": group, "password": "hunter22hunter22"});
    s.xrpc.post("com.atproto.admin.updateAccountPassword", &body, &Auth::Admin).await.err(400, "InvalidRequest");
    let body = json!({"account": group, "email": "g@example.com"});
    s.xrpc.post("com.atproto.admin.updateAccountEmail", &body, &Auth::Admin).await.err(400, "InvalidRequest");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bad_input_makes_no_group() {
    let s = spawn().await;
    create_group(&s, "did:plc:x", json!({"joinPolicy": "whenever"})).await.err(400, "InvalidRequest");
    create_group(&s, "not a did", json!({})).await.err(400, "InvalidRequest");
    let body = json!({"handle": handle("grp"), "founder": "did:plc:x"});
    s.xrpc.post("vlpds.admin.createGroup", &body, &Auth::None).await.err_status(401);
}

/// Only a group takes `org.atgrp.policy` (spec: a peer of the baseline
/// policies, which group hosts implement).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_account_cannot_use_the_group_policy() {
    let s = spawn().await;
    let a = SpaceClient::new(&s, "gpol", "space:com.example.x?collection=com.example.y&manage=create").await;
    let body =
        json!({"spaceType": "com.example.x", "skey": "a", "policy": {"$type": "org.atgrp.policy", "grants": []}});
    a.post("com.atproto.space.createSpace", body).await.err(400, "UnsupportedPolicy");
}
