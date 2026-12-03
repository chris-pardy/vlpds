//! A group's moderation (`--groups`, src/groups/moderation.rs,
//! src/xrpc/groups_mod.rs), after vivarium's "moderation" tests.
//!
//! Without group sessions (tests/all/groups_acting.rs
//! `a_moderator_works_the_queue_as_the_group` has one): the group's side
//! (`mod.querySubjects`, `mod.querySubjectHistory`, `mod.updateSubject`)
//! runs here through `groups_mod::call_as_member_for_test`, as a named
//! member with what their roles hold, and writes as the group (labels, an
//! ejection) through `moderation::write_as_for_test`, as that member or
//! the host, with the follow-ups a write as the group gets.
use crate::common::spaces::SpaceClient;
use crate::common::*;
use vlpds::groups::check::Action;
use vlpds::groups::join::{self, GroupWrite};
use vlpds::groups::model::{GroupPolicy, SpaceRef};
use vlpds::groups::moderation::{self as m, write_as_for_test};
use vlpds::groups::view::members_space;
use vlpds::space::repo::SpaceOp;
use vlpds::space::rows::{Policy, SpaceRow};
use vlpds::xrpc::groups_mod::call_as_member_for_test;

const REPORT: &str = "org.atgrp.mod.submitReport";
const APPEAL: &str = "org.atgrp.mod.submitAppeal";
const SELF: &str = "org.atgrp.mod.querySelfHistory";
const SUBJECTS: &str = "org.atgrp.mod.querySubjects";
const HISTORY: &str = "org.atgrp.mod.querySubjectHistory";
const UPDATE: &str = "org.atgrp.mod.updateSubject";
const LEAVE: &str = "org.atgrp.leaveGroup";
const LABEL: &str = "com.atproto.label.record";
const THREAD: &str = "com.example.thread";

trait Must<T> {
    fn must(self) -> T;
}

impl<T> Must<T> for Result<T, vlatproto::xrpc::XrpcError> {
    fn must(self) -> T {
        match self {
            Ok(v) => v,
            Err(e) => panic!("{} {}: {}", e.status, e.error, e.message),
        }
    }
}

fn reason(r: &str) -> String {
    format!("org.atgrp.mod.defs#reason{r}")
}

async fn spawn() -> TestServer {
    TestServer::spawn_with(|c| {
        c.spaces = true;
        c.groups = true;
    })
    .await
}

async fn create_group(s: &TestServer, founder: &str, extra: J) -> String {
    let mut body = json!({"handle": format!("{}.{HANDLE_DOMAIN}", unique_name("grp")), "founder": founder});
    body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    let g = s.xrpc.post("vlpds.admin.createGroup", &body, &Auth::Admin).await.ok();
    g["did"].as_str().unwrap().to_string()
}

/// getServiceAuth for `a`, to this host's `#atgrp`, for `lxm`.
async fn token(s: &TestServer, a: &TestAccount, lxm: &str) -> String {
    let aud = format!("{}#atgrp", s.pds_did().await);
    let r = s.xrpc.get("com.atproto.server.getServiceAuth", &[("aud", &aud), ("lxm", lxm)], &a.auth()).await.ok();
    r["token"].as_str().unwrap().to_string()
}

/// A person procedure, by service auth.
async fn as_person(s: &TestServer, a: &TestAccount, nsid: &str, body: J) -> Resp {
    let t = token(s, a, nsid).await;
    s.xrpc.post(nsid, &body, &Auth::Bearer(t)).await
}

/// A person query, by service auth.
async fn as_person_get(s: &TestServer, a: &TestAccount, nsid: &str, q: &[(&str, &str)]) -> Resp {
    let t = token(s, a, nsid).await;
    s.xrpc.get(nsid, q, &Auth::Bearer(t)).await
}

/// The group's side, as `member`.
async fn as_group(s: &TestServer, group: &str, member: &str, nsid: &str, input: J) -> Result<J, (u16, String)> {
    call_as_member_for_test(&s.app, group, member, nsid, input).await.map_err(|e| (e.status.as_u16(), e.error))
}

fn err(r: Result<J, (u16, String)>) -> (u16, String) {
    r.expect_err("refused")
}

/// bob posts in a forum members read and write; carol moderates.
struct Forum {
    s: TestServer,
    group: String,
    alice: TestAccount,
    bob: TestAccount,
    carol: TestAccount,
    dave: TestAccount,
    forum: SpaceRef,
    post: String,
    cid: String,
}

fn put(collection: &str, rkey: &str, value: J) -> GroupWrite {
    GroupWrite { action: Action::Create, collection: collection.into(), rkey: rkey.into(), value: Some(value) }
}

fn delete(collection: &str, rkey: &str) -> GroupWrite {
    GroupWrite { action: Action::Delete, collection: collection.into(), rkey: rkey.into(), value: None }
}

fn label(uri: &str, val: &str) -> J {
    json!({"uri": uri, "val": val, "cts": vlatproto::events::now_rfc3339()})
}

async fn with_forum(p: &str) -> Forum {
    let s = spawn().await;
    let alice = s.create_account(&format!("{p}alice")).await;
    let carol = s.create_account(&format!("{p}carol")).await;
    let dave = s.create_account(&format!("{p}dave")).await;
    let app =
        SpaceClient::new(&s, &format!("{p}bob"), &format!("space:com.example.forum?authority=*&collection={THREAD}"))
            .await;
    let bob = TestAccount {
        did: app.did.clone(),
        handle: app.handle.clone(),
        password: String::new(),
        email: String::new(),
        access: app.session_jwt.clone(),
        refresh: String::new(),
    };
    let group = create_group(&s, &alice.did, json!({})).await;
    join::admit(&s.app, &group, &bob.did, None).await.must();
    let moderator = json!({
        "permissions": ["include:org.atgrp.authModerate", "space:*?collection=com.atproto.label.record"],
        "canAssign": ["member"],
    });
    let members = members_space(&group);
    write_as_for_test(&s.app, &group, Some(&alice.did), &members, vec![put("org.atgrp.role", "moderator", moderator)])
        .await
        .must();
    join::admit(&s.app, &group, &carol.did, Some(vec!["moderator".into(), "member".into()])).await.must();
    // the group's forum, made as the host
    let forum = SpaceRef::new(&group, "com.example.forum", "general");
    let policy: GroupPolicy = serde_json::from_value(json!({"grants": [
        {"role": "admin", "read": true},
        {"role": "member", "read": true, "write": true},
    ]}))
    .unwrap();
    let row = SpaceRow {
        uri: forum.uri(),
        policy: Policy::Group(policy),
        created_at: vlatproto::events::now_rfc3339(),
        deleted_at: None,
    };
    vlpds::xrpc::space::submit_space_for_test(&s.app, &group, &forum.uri(), SpaceOp::CreateSpace { row }, None)
        .await
        .must();
    let posted = app
        .post(
            "com.atproto.space.createRecord",
            json!({"space": forum.uri(), "repo": bob.did, "collection": THREAD, "rkey": "one",
                   "record": {"$type": THREAD, "text": "rude"}}),
        )
        .await
        .ok();
    let post = posted["uri"].as_str().unwrap().to_string();
    assert_eq!(post, format!("{}/{}/{THREAD}/one", forum.uri(), bob.did));
    let cid = posted["cid"].as_str().unwrap().to_string();
    Forum { s, group, alice, bob, carol, dave, forum, post, cid }
}

impl Forum {
    async fn report(&self, who: &TestAccount, body: J) -> Resp {
        let mut b = json!({"group": self.group, "reasonType": reason("Rude")});
        b.as_object_mut().unwrap().extend(body.as_object().unwrap().clone());
        as_person(&self.s, who, REPORT, b).await
    }

    async fn appeal(&self, who: &TestAccount, subject: &str, note: Option<&str>) -> Resp {
        let mut b = json!({"group": self.group, "subject": subject});
        if let Some(n) = note {
            b["note"] = json!(n);
        }
        as_person(&self.s, who, APPEAL, b).await
    }

    /// As carol, the moderator.
    async fn moderate(&self, nsid: &str, input: J) -> Result<J, (u16, String)> {
        as_group(&self.s, &self.group, &self.carol.did, nsid, input).await
    }

    async fn subjects(&self, q: J) -> Vec<J> {
        self.moderate(SUBJECTS, q).await.unwrap()["subjects"].as_array().unwrap().clone()
    }

    async fn subject_names(&self, q: J) -> Vec<String> {
        self.subjects(q).await.iter().map(|s| s["subject"].as_str().unwrap().to_string()).collect()
    }

    async fn history(&self, subject: &str, q: J) -> Vec<J> {
        let mut input = json!({"subject": subject});
        input.as_object_mut().unwrap().extend(q.as_object().unwrap().clone());
        self.moderate(HISTORY, input).await.unwrap()["events"].as_array().unwrap().clone()
    }

    async fn update(&self, input: J) -> Result<J, (u16, String)> {
        self.moderate(UPDATE, input).await
    }

    /// Writes as the group in `space`, as carol.
    async fn write(&self, space: &SpaceRef, w: GroupWrite) -> Result<(), (u16, String)> {
        write_as_for_test(&self.s.app, &self.group, Some(&self.carol.did), space, vec![w])
            .await
            .map(|_| ())
            .map_err(|e| (e.status.as_u16(), e.error))
    }
}

fn kinds(events: &[J]) -> Vec<String> {
    events.iter().map(|e| e["event"]["$type"].as_str().unwrap().split('#').nth(1).unwrap().to_string()).collect()
}

/// vivarium "a report opens a subject, which moderators resolve, tag and note".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_report_opens_a_subject_which_moderators_resolve_tag_and_note() {
    let f = with_forum("o").await;
    let (alice, bob, carol) = (&f.alice, &f.bob, &f.carol);
    let filed = f.report(alice, json!({"subject": f.post, "cid": f.cid, "reason": "mean"})).await.ok();
    assert!(filed["eventId"].is_string() && filed["createdAt"].is_string(), "{filed}");
    f.report(bob, json!({"subject": alice.did})).await.ok();
    let queue = f.subjects(json!({})).await;
    assert_eq!(queue.len(), 2);
    assert_eq!(
        (&queue[0]["subject"], &queue[0]["cid"], &queue[0]["status"], &queue[0]["reportCount"], &queue[0]["tags"]),
        (&json!(f.post), &json!(f.cid), &json!("open"), &json!(1), &json!([]))
    );
    assert_eq!((&queue[1]["subject"], &queue[1]["status"]), (&json!(alice.did), &json!("open")));
    assert!(queue[1].get("cid").is_none());
    assert_eq!(f.subject_names(json!({"sort": "newest"})).await, [alice.did.clone(), f.post.clone()]);

    let updated = f
        .update(json!({"subject": f.post, "status": "resolved", "note": "talked to them", "addTags": ["escalated"]}))
        .await
        .unwrap();
    assert_eq!((&updated["status"], &updated["tags"]), (&json!("resolved"), &json!(["escalated"])));
    assert_eq!(f.subject_names(json!({"status": "open"})).await, std::slice::from_ref(&alice.did));
    assert_eq!(f.subject_names(json!({"tags": ["escalated"]})).await, std::slice::from_ref(&f.post));
    assert_eq!(f.subject_names(json!({"tags": ["nope", "escalated"]})).await, std::slice::from_ref(&f.post));
    assert_eq!(f.subject_names(json!({"sort": "updated"})).await[0], f.post);
    // another report reopens it
    f.report(alice, json!({"subject": f.post})).await.ok();
    let first = &f.subjects(json!({})).await[0];
    assert_eq!(
        (&first["status"], &first["reportCount"], &first["tags"]),
        (&json!("open"), &json!(2), &json!(["escalated"]))
    );
    assert_eq!(first["cid"], json!(f.cid), "a report without a cid keeps the one held");

    let events = f.history(&f.post, json!({"sort": "oldest"})).await;
    assert_eq!(kinds(&events), ["reportEvent", "statusEvent", "tagEvent", "reportEvent"]);
    assert_eq!((&events[0]["createdBy"], &events[0]["cid"]), (&json!(alice.did), &json!(f.cid)));
    assert_eq!(events[0]["event"]["reason"], "mean");
    assert_eq!(events[0]["event"]["reasonType"], json!(reason("Rude")));
    assert_eq!((&events[1]["createdBy"], &events[1]["event"]["note"]), (&json!(carol.did), &json!("talked to them")));
    assert_eq!(events[2]["event"], json!({"$type": "org.atgrp.mod.defs#tagEvent", "add": ["escalated"]}));
    assert_eq!(f.history(&f.post, json!({"cid": f.cid})).await.len(), 1);
    // newest first by default
    assert_eq!(kinds(&f.history(&f.post, json!({})).await)[0], "reportEvent");
    assert_eq!(f.history(&f.post, json!({})).await[0]["eventId"], events[3]["eventId"]);

    // pages
    let page = f.moderate(HISTORY, json!({"subject": f.post, "limit": "3"})).await.unwrap();
    assert_eq!(page["events"].as_array().unwrap().len(), 3);
    let rest = f.history(&f.post, json!({"limit": "3", "cursor": page["cursor"]})).await;
    assert_eq!(rest.len(), 1);
    assert_eq!(rest[0]["eventId"], events[0]["eventId"]);
    let page = f.moderate(SUBJECTS, json!({"limit": "1"})).await.unwrap();
    assert_eq!(page["subjects"][0]["subject"], json!(f.post));
    let next = f.moderate(SUBJECTS, json!({"limit": "1", "cursor": page["cursor"]})).await.unwrap();
    assert_eq!(next["subjects"][0]["subject"], json!(alice.did));
    let last = f.moderate(SUBJECTS, json!({"limit": "1", "cursor": next["cursor"]})).await.unwrap();
    assert_eq!(last, json!({"subjects": []}));
    for sort in ["newest", "updated"] {
        let page = f.moderate(SUBJECTS, json!({"limit": "1", "sort": sort})).await.unwrap();
        let next = f.moderate(SUBJECTS, json!({"limit": "1", "sort": sort, "cursor": page["cursor"]})).await.unwrap();
        assert_ne!(page["subjects"][0]["subject"], next["subjects"][0]["subject"], "{sort}");
        assert_eq!(next["subjects"].as_array().unwrap().len(), 1, "{sort}");
    }
    // a tag removed, and a note alone (the status as it was)
    let updated =
        f.update(json!({"subject": f.post, "removeTags": ["escalated", "never"], "note": "hm"})).await.unwrap();
    assert_eq!((&updated["status"], &updated["tags"]), (&json!("open"), &json!([])));
    let events = f.history(&f.post, json!({"limit": "2"})).await;
    assert_eq!(events[0]["event"], json!({"$type": "org.atgrp.mod.defs#tagEvent", "remove": ["escalated"]}));
    assert_eq!(events[1]["event"], json!({"$type": "org.atgrp.mod.defs#statusEvent", "status": "open", "note": "hm"}));
    // nothing to change: no event
    let before = f.history(&f.post, json!({})).await.len();
    f.update(json!({"subject": f.post, "status": "open", "removeTags": ["gone"]})).await.unwrap();
    assert_eq!(f.history(&f.post, json!({})).await.len(), before);
}

/// vivarium "refusals", and the errors and cursors of every method.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refusals() {
    let f = with_forum("r").await;
    let (alice, bob, dave) = (&f.alice, &f.bob, &f.dave);
    let other = create_group(&f.s, &alice.did, json!({})).await;
    // dave can't read the forum: to him it isn't there
    f.report(dave, json!({"subject": f.post})).await.err(400, "InvalidSubject");
    // nor the members space an account is seen in
    f.report(dave, json!({"subject": bob.did})).await.err(400, "InvalidSubject");
    f.report(bob, json!({"subject": dave.did})).await.err(400, "InvalidSubject");
    let b = json!({"group": other, "subject": f.post, "reasonType": reason("Rude")});
    as_person(&f.s, bob, REPORT, b).await.err(400, "InvalidSubject");
    f.report(bob, json!({"subject": format!("at://{}/app.bsky.feed.post/x", bob.did)}))
        .await
        .err(400, "InvalidSubject");
    let gone = format!("at:space/{}/com.example.forum/gone/{}/{THREAD}/one", f.group, bob.did);
    f.report(bob, json!({"subject": gone})).await.err(400, "InvalidSubject");
    let rule = format!("{}/{}/org.atgrp.rule/x", f.forum.uri(), f.group);
    f.report(bob, json!({"subject": f.post, "rule": rule})).await.err(400, "InvalidRequest");
    for not_a_group in [dave.did.as_str(), "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"] {
        let b = json!({"group": not_a_group, "subject": f.post, "reasonType": reason("Rude")});
        as_person(&f.s, bob, REPORT, b).await.err(400, "GroupNotFound");
        as_person(&f.s, bob, APPEAL, json!({"group": not_a_group, "subject": bob.did})).await.err(400, "GroupNotFound");
        as_person_get(&f.s, bob, SELF, &[("group", not_a_group)]).await.err(400, "GroupNotFound");
    }
    // input is held to the lexicon
    f.report(bob, json!({"subject": f.post, "reasonType": 7})).await.err(400, "InvalidRequest");
    as_person(&f.s, bob, REPORT, json!({"group": f.group, "subject": f.post})).await.err(400, "InvalidRequest");
    as_person_get(&f.s, bob, SELF, &[]).await.err(400, "InvalidRequest");

    assert_eq!(err(f.update(json!({"subject": f.post, "status": "resolved"})).await), (400, "SubjectNotFound".into()));
    assert_eq!(err(f.update(json!({"subject": dave.did, "status": "resolved"})).await), (400, "InvalidSubject".into()));
    assert_eq!(err(f.update(json!({"subject": f.post, "addTags": ["Not OK"]})).await), (400, "InvalidRequest".into()));
    assert_eq!(err(f.update(json!({"subject": f.post, "status": "closed"})).await), (400, "InvalidRequest".into()));
    assert_eq!(err(f.moderate(SUBJECTS, json!({"sort": "random"})).await), (400, "InvalidRequest".into()));
    assert_eq!(err(f.moderate(SUBJECTS, json!({"limit": "101"})).await), (400, "InvalidRequest".into()));
    assert_eq!(err(f.moderate(HISTORY, json!({"subject": dave.did})).await), (400, "InvalidSubject".into()));
    assert_eq!(err(f.moderate(HISTORY, json!({"subject": f.post, "sort": "updated"})).await).1, "InvalidRequest");
    for bad in ["x", "-1", "1.5", "99999999999999999999999"] {
        assert_eq!(err(f.moderate(SUBJECTS, json!({"cursor": bad})).await), (400, "InvalidCursor".into()), "{bad}");
        let e = err(f.moderate(HISTORY, json!({"subject": f.post, "cursor": bad})).await);
        assert_eq!(e, (400, "InvalidCursor".into()), "{bad}");
        let r = as_person_get(&f.s, bob, SELF, &[("group", &f.group), ("cursor", bad)]).await;
        r.err(400, "InvalidCursor");
    }
    // the methods take authModerate: a plain member and a stranger hold nothing
    for who in [&bob.did, &dave.did] {
        for (nsid, input) in
            [(SUBJECTS, json!({})), (HISTORY, json!({"subject": f.post})), (UPDATE, json!({"subject": f.post}))]
        {
            let e = err(as_group(&f.s, &f.group, who, nsid, input).await);
            assert_eq!(e, (403, "Forbidden".into()), "{nsid}");
        }
    }
    // and a group session: a person's is refused
    f.s.xrpc.get(SUBJECTS, &[], &alice.auth()).await.err(403, "Forbidden");
    f.s.xrpc.get(HISTORY, &[("subject", &f.post)], &alice.auth()).await.err(403, "Forbidden");
    f.s.xrpc.post(UPDATE, &json!({"subject": f.post}), &alice.auth()).await.err(403, "Forbidden");

    // the group's labeler narrows what it takes
    let labeler = json!({
        "policies": {"labelValues": ["!hide"]},
        "reasonTypes": [reason("Spam")],
        "subjectTypes": ["record"],
        "subjectCollections": [THREAD],
    });
    let members = members_space(&f.group);
    write_as_for_test(&f.s.app, &f.group, Some(&alice.did), &members, vec![put("org.atgrp.labeler", "self", labeler)])
        .await
        .must();
    f.report(alice, json!({"subject": f.post})).await.err(400, "InvalidRequest");
    let spam = reason("Spam");
    f.report(alice, json!({"subject": f.post, "reasonType": spam})).await.ok();
    f.report(alice, json!({"subject": bob.did, "reasonType": spam})).await.err(400, "InvalidRequest");
}

/// vivarium "a report may cite a rule of the group".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_report_may_cite_a_rule_of_the_group() {
    let f = with_forum("u").await;
    let members = members_space(&f.group);
    let rkey = "3jzfcijpj2z2a";
    let rule = json!({"title": "Be kind", "text": "Please."});
    write_as_for_test(&f.s.app, &f.group, Some(&f.alice.did), &members, vec![put("org.atgrp.rule", rkey, rule)])
        .await
        .must();
    let uri = format!("{}/{}/org.atgrp.rule/{rkey}", members.uri(), f.group);
    f.report(&f.alice, json!({"subject": f.post, "reasonType": reason("Violation"), "rule": uri})).await.ok();
    assert_eq!(f.history(&f.post, json!({})).await[0]["event"]["rule"], json!(uri));
    // a rule the group doesn't have
    let missing = format!("{}/{}/org.atgrp.rule/3jzfcijpj2z2b", members.uri(), f.group);
    f.report(&f.alice, json!({"subject": f.post, "rule": missing})).await.err(400, "InvalidRequest");
}

/// vivarium "labels stay beside their subject and go in the history"; a
/// label the host writes is the group's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn labels_stay_beside_their_subject_and_go_in_the_history() {
    let f = with_forum("l").await;
    let members = members_space(&f.group);
    let tid = "3jzfcijpj2z2a";
    f.write(&f.forum, put(LABEL, tid, label(&f.post, "!hide"))).await.unwrap();
    // another space's record; an account, outside members
    let e = f.write(&members, put(LABEL, "3jzfcijpj2z2b", label(&f.post, "!hide"))).await.unwrap_err();
    assert_eq!(e, (400, "InvalidRequest".into()));
    let e = f.write(&f.forum, put(LABEL, "3jzfcijpj2z2b", label(&f.bob.did, "!hide"))).await.unwrap_err();
    assert_eq!(e, (400, "InvalidRequest".into()));
    f.write(&members, put(LABEL, "3jzfcijpj2z2b", label(&f.bob.did, "!hide"))).await.unwrap();
    let e = f.write(&f.forum, put(LABEL, "3jzfcijpj2z2c", label(&f.post, "Not OK"))).await.unwrap_err();
    assert_eq!(e, (400, "InvalidRequest".into()));
    // bob, a member, may not label
    let e = write_as_for_test(
        &f.s.app,
        &f.group,
        Some(&f.bob.did),
        &f.forum,
        vec![put(LABEL, "3jzfcijpj2z2d", label(&f.post, "!hide"))],
    )
    .await
    .unwrap_err();
    assert_eq!(e.error, "Forbidden");
    f.write(&f.forum, delete(LABEL, tid)).await.unwrap();
    let uri = format!("{}/{}/{LABEL}/{tid}", f.forum.uri(), f.group);
    let events = f.history(&f.post, json!({"sort": "oldest"})).await;
    let shown: Vec<J> = events.iter().map(|e| e["event"].clone()).collect();
    assert_eq!(
        shown,
        [
            json!({"$type": "org.atgrp.mod.defs#labelEvent", "uri": uri, "val": "!hide"}),
            json!({"$type": "org.atgrp.mod.defs#labelEvent", "uri": uri, "val": "!hide", "deleted": true}),
        ]
    );
    assert_eq!(events[0]["createdBy"], json!(f.carol.did));
    assert_eq!(f.history(&f.bob.did, json!({})).await.len(), 1);
    // labeling isn't reporting: the queue holds only what was reported
    assert_eq!(f.subjects(json!({})).await, Vec::<J>::new());

    // written by the host (no member acting), with the version it labels
    let host = vec![put(
        LABEL,
        "3jzfcijpj2z2e",
        json!({"uri": f.post, "cid": f.cid, "val": "!warn", "cts": vlatproto::events::now_rfc3339()}),
    )];
    write_as_for_test(&f.s.app, &f.group, None, &f.forum, host).await.must();
    let newest = &f.history(&f.post, json!({})).await[0];
    assert_eq!((&newest["createdBy"], &newest["cid"]), (&json!(f.group), &json!(f.cid)));
    assert_eq!(newest["event"]["val"], "!warn");
    assert_eq!(f.history(&f.post, json!({"cid": f.cid})).await.len(), 1);
    // and through the host write path itself, then record_effects
    let view = vlpds::groups::view::GroupView::load(&f.s.app, &f.group).await.must();
    let w = vec![delete(LABEL, "3jzfcijpj2z2e")];
    let (_, effects) = join::write_checked(&f.s.app, &view, &f.forum, None, w).await.must();
    assert_eq!(effects.labels.len(), 1);
    m::record_effects(&f.s.app, &f.group, None, &effects).await;
    let newest = &f.history(&f.post, json!({})).await[0];
    assert_eq!((&newest["event"]["val"], &newest["event"]["deleted"]), (&json!("!warn"), &json!(true)));
}

/// vivarium "the moderated can appeal and see their own history, even once out".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_moderated_can_appeal_and_see_their_own_history_even_once_out() {
    let f = with_forum("a").await;
    let (alice, bob, carol) = (&f.alice, &f.bob, &f.carol);
    f.appeal(bob, &f.post, None).await.err(400, "NotAppealable");
    f.appeal(alice, &f.post, None).await.err(400, "InvalidSubject");
    f.appeal(alice, &bob.did, None).await.err(400, "InvalidSubject");
    f.report(alice, json!({"subject": f.post, "reason": "mean"})).await.ok();
    f.write(&f.forum, put(LABEL, "3jzfcijpj2z2a", label(&f.post, "!hide"))).await.unwrap();
    f.update(json!({"subject": f.post, "note": "between us"})).await.unwrap();
    f.update(json!({"subject": f.post, "status": "resolved", "note": "done", "addTags": ["seen"]})).await.unwrap();
    f.appeal(bob, &f.post, Some("it was a joke")).await.ok();
    let open = &f.subjects(json!({"status": "open"})).await[0];
    assert_eq!((&open["subject"], &open["reportCount"]), (&json!(f.post), &json!(1)));

    f.appeal(bob, &bob.did, None).await.err(400, "NotAppealable");
    let members = members_space(&f.group);
    f.write(&members, delete("org.atgrp.membership", &bob.did)).await.unwrap();
    let newest = &f.history(&bob.did, json!({})).await[0];
    assert_eq!(newest["createdBy"], json!(carol.did));
    assert_eq!(newest["event"], json!({"$type": "org.atgrp.mod.defs#ejectEvent"}));
    f.appeal(bob, &bob.did, None).await.ok();
    // the appeal put the ejected account in the queue
    assert!(f.subject_names(json!({"status": "open"})).await.contains(&bob.did));

    let own = |q: Vec<(&'static str, String)>| {
        let (s, bob, group) = (&f.s, bob, f.group.clone());
        async move {
            let mut params = vec![("group", group), ("sort", "oldest".to_string())];
            params.extend(q);
            let p: Vec<(&str, &str)> = params.iter().map(|(k, v)| (*k, v.as_str())).collect();
            as_person_get(s, bob, SELF, &p).await
        }
    };
    let events = own(vec![]).await.ok()["events"].as_array().unwrap().clone();
    assert_eq!(kinds(&events), ["labelEvent", "statusEvent", "appealEvent", "ejectEvent", "appealEvent"]);
    let text = serde_json::to_string(&events).unwrap();
    for hidden in ["createdBy", "between us", "done", "mean", "seen"] {
        assert!(!text.contains(hidden), "{hidden} in {text}");
    }
    assert_eq!(own(vec![("subject", bob.did.clone())]).await.ok()["events"].as_array().unwrap().len(), 2);
    let page = own(vec![("limit", "2".into())]).await.ok();
    assert_eq!(page["events"].as_array().unwrap().len(), 2);
    let rest = own(vec![("limit", "2".into()), ("cursor", page["cursor"].as_str().unwrap().into())]).await.ok();
    assert_eq!(kinds(rest["events"].as_array().unwrap()), ["appealEvent", "ejectEvent"]);
    let q = [("group", f.group.as_str()), ("subject", f.post.as_str())];
    as_person_get(&f.s, alice, SELF, &q).await.err(400, "InvalidSubject");
    assert_eq!(as_person_get(&f.s, alice, SELF, &[("group", &f.group)]).await.ok(), json!({"events": []}));
    // leaving isn't an ejection
    as_person(&f.s, carol, LEAVE, json!({"group": f.group})).await.ok();
    f.appeal(carol, &carol.did, None).await.err(400, "NotAppealable");
    assert_eq!(as_person_get(&f.s, carol, SELF, &[("group", &f.group)]).await.ok(), json!({"events": []}));
}

/// From a session here, `atproto-proxy: <this service>#atgrp` is served in
/// process, as the session's account.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_here_reports_through_the_proxy_header() {
    let f = with_forum("p").await;
    let me = format!("{}#atgrp", f.s.pds_did().await);
    let body = json!({"group": f.group, "subject": f.post, "reasonType": reason("Spam")});
    let rb = f.s.xrpc.http.post(format!("{}/xrpc/{REPORT}", f.s.url)).bearer_auth(&f.alice.access);
    f.s.xrpc.send(rb.header("atproto-proxy", &me).json(&body)).await.ok();
    assert_eq!(f.subject_names(json!({})).await, std::slice::from_ref(&f.post));
    let rb = f.s.xrpc.http.get(format!("{}/xrpc/{SELF}", f.s.url)).bearer_auth(&f.bob.access);
    let r = f.s.xrpc.send(rb.header("atproto-proxy", &me).query(&[("group", &f.group)])).await.ok();
    assert_eq!(r, json!({"events": []}), "a report is not told to its subject");
    // without a session
    let rb = f.s.xrpc.http.get(format!("{}/xrpc/{SELF}", f.s.url)).header("atproto-proxy", &me);
    f.s.xrpc.send(rb.query(&[("group", &f.group)])).await.err_status(401);
}

/// The moderation rows are the group's: deleting the group sweeps them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_the_group_sweeps_its_moderation_rows() {
    let f = with_forum("d").await;
    f.report(&f.alice, json!({"subject": f.post})).await.ok();
    f.write(&f.forum, put(LABEL, "3jzfcijpj2z2a", label(&f.post, "!hide"))).await.unwrap();
    let rows = || async {
        let p = f.s.app.partition(&f.group).ok().unwrap();
        let prefix = vlpds::state::space_did_prefix(vlpds::state::SPACE_MOD_FAMILY, &f.group);
        let end = vlsync_store::keys::prefix_end(&prefix);
        let mut iter = p.db.scan(prefix..end).await.unwrap();
        let mut n = 0;
        while iter.next().await.unwrap().is_some() {
            n += 1;
        }
        n
    };
    // the subject, its three orders, and two events with two index entries each
    assert_eq!(rows().await, 4 + 6);
    f.s.xrpc.post("com.atproto.admin.deleteAccount", &json!({"did": f.group}), &Auth::Admin).await.ok();
    assert_eq!(rows().await, 0);
    f.report(&f.alice, json!({"subject": f.post})).await.err(400, "GroupNotFound");
}
