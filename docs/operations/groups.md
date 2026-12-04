---
title: Groups
section: Operations
order: 118
status: draft
summary: "Atmosphere Groups (org.atgrp.*): group accounts with no credentials of their own, whose records live in their own spaces under the org.atgrp.policy space policy, and whose members act for them as far as their roles allow."
---

```hero
diagram:
  caption: "A group is an account here with a meta space (its public face: about, config) and a members space (roles, memberships, the space index). Each of its spaces carries an org.atgrp.policy saying what each role may read and write. Members are accounts anywhere; what a member may do as the group comes from their roles."
  nodes:
    - { id: g, label: Group account, sub: "no password · no email", at: [14, 0], size: [12, 2.6], tone: accent }
    - { id: meta, label: meta space, sub: "about · config", at: [0, 6], size: [11, 2.6], tone: violet }
    - { id: mem, label: members space, sub: "roles · memberships", at: [14.5, 6], size: [11, 2.6], tone: violet }
    - { id: sp, label: group spaces, sub: "org.atgrp.policy", at: [29, 6], size: [11, 2.6], tone: violet }
    - { id: m, label: Members, sub: "here or on other PDSes", at: [14.5, 12], size: [11, 2.6], tone: amber }
  edges:
    - g -> meta
    - g -> mem
    - g -> sp
    - "m -> mem: read · write by role"
facts:
  - { value: "off", label: by default, note: "--groups (VLPDS_GROUPS); needs --spaces", tone: amber }
  - { value: "0", label: credentials of a group's own, note: "no password, email or second factor; its app passwords are members'", tone: blue }
  - { value: "2", label: spaces every group has, note: "org.atgrp.meta/self · org.atgrp.members/self", tone: violet }
```

[Atmosphere Groups](https://atmospheregroups.org/spec) model a group (a club, a
team, a forum) as an atproto account whose data lives in
[spaces](../spaces/index.md). vlpds hosts groups as the reference group host
(`bluesky-social/group-host`) does, behind `--groups`. This page is a draft:
the flag is a work in progress, and the parts listed under
[What's not here yet](#what-s-not-here-yet) are coming.

## Turning it on

`--groups` (`VLPDS_GROUPS=true`) needs `--spaces`; the server refuses to start
with one and not the other. With it:

- `describeServer` says `vlpds.groups: true`.
- The service's DID document (`/.well-known/did.json`, for a `did:web`
  service DID) lists `#atgrp` (`AtgrpGroupHost`) beside `#atproto_pds`, so
  people's PDSes can reach this server's group methods with
  `atproto-proxy: <service did>#atgrp`.
- Spaces may use the `org.atgrp.policy` space policy, but only spaces whose
  authority is a group hosted here. Any other account gets
  `UnsupportedPolicy`, and a group can use no other policy.

Without it nothing changes. `org.atgrp.*` calls are proxied like any other
NSID, so people here can still belong to groups hosted elsewhere. The bundled
`org.atgrp.*` lexicons validate those records either way.

## A group account

A group has a DID, a handle, a repo and a signing key like any account. It has
no password, email, second factor or sign-in provider, and it can't control
accounts or be controlled. Members act for it instead, over OAuth or with an
app password a member made for it, which acts for that member
([Group app passwords](#group-app-passwords)).
`updateAccountPassword`, `updateAccountEmail` and `setAccountControllers` refuse
a group with `InvalidRequest` "A group has no credentials of its own".

The operator makes one with `vlpds.admin.createGroup` (Basic admin auth;
audited as `group.create`):

```bash
curl -u admin:$ADMIN_PASSWORD -H 'content-type: application/json' \
  https://pds.example.com/xrpc/vlpds.admin.createGroup \
  -d '{"handle": "garden.pds.example.com", "founder": "did:plc:alice",
       "displayName": "Garden Club", "joinPolicy": "approval", "publicRead": true}'
```

As the reference host, the new group gets:

| Where | What |
|---|---|
| meta space `org.atgrp.meta/self` | `org.atgrp.about/self` (display name, description), `org.atgrp.config/self` (`joinPolicy`: `open`, `approval` (default) or `invite`); readable by `admin` and `member`, and by anyone unless `publicRead: false` |
| members space `org.atgrp.members/self` | roles `admin` (every permission, may assign every role) and `member` (the default role, no permissions); the founder's membership with both; readable and writable by `admin` and `member` |
| public repo | `org.atgrp.declaration/self`, for discovery, unless the group is private |

Each space's policy is published in it as `com.atproto.space.policy/self` so
members can read it.

## Who can read a group space

A space under `org.atgrp.policy` admits:

- the group itself;
- anyone, for reads, when the policy has `publicRead`;
- a member holding a role that the policy grants `read` (or `write`, for
  their own records in the space's writer set).

A refused credential gets `SpaceNotFound`, as any space answers a reader it
refuses. Roles and memberships are read from the group's own records at each
decision, so a role change takes effect on the next credential and the next
notification.

## Signing in as a group

A member signs an app in to a group over OAuth, as they would to their own
account. The session's `did` (the token's `sub`) is the group; the member is
recorded with it, and the token response says who with `member`.

- **Choosing the group.** After signing in, the "Continue as" list shows the
  groups hosted here that the account belongs to ("A group you're a member
  of"). A `login_hint` naming the group goes straight to its consent once a
  member is signed in. The sign-in form never fills in a group's handle: a
  group has no password, so a member signs in with their own account. A
  member from another PDS signs in there first ([owner
  sign-in](controlled-accounts.md)), which `--groups` turns on as
  `--controlled-accounts` does.
- **Not a member.** An account that isn't a member of the hinted group gets
  "You aren't a member of @group" (403), never a token for itself instead.
- **What's granted.** The consent screen shows the request cut down to what
  the member's roles hold now ("Signed in as @member, acting for the group
  @group"). Whatever the roles don't hold is listed under "Not granted", and
  the token gets only the rest. `transition:generic`, and `rpc:` for
  methods outside `org.atgrp.*`, need a role holding the whole repo
  (`repo:*`). A group's session never gets `account:` or `identity:`.
- **Remembered consent** is kept per member: another member signing the same
  app in to the group is asked again.
- **Refresh.** At every refresh the member must still be a member, their
  password unchanged since the approval, and the group active. Otherwise the
  session ends (`invalid_grant`).
- **Never full access**, whatever the client. `createAppPassword`, TOTP,
  email, account deletion, preferences and the default AppView proxy all
  refuse it. `getServiceAuth` and `atproto-proxy` take a role holding the
  whole repo ([Speaking as the group elsewhere](#speaking-as-the-group-elsewhere)).
- **Making a group.** `prompt=create` with a scope that asks to act as a group
  (its meta or members space, `include:org.atgrp.authManage*` or
  `authModerate`, or an `org.atgrp` moderation method) shows a page with a
  handle and display name. The signed-in account founds the group there and
  then approves the app for it. It is rate-limited as sign-ups are.

## Acting as the group

Every request on a group's session is checked twice: the token's scope first
(`403 ScopeMissingError`), then the member's roles as they stand now (`403
Forbidden` "Your roles in the group do not allow this operation"). Taking a
role away narrows every session of that member at once, with no new token.

A write as the group is checked as one batch, judged by the roles before it:

- **Placement.** Each `org.atgrp.*` record has its space, key and shape (an
  `org.atgrp.about` only at `meta/self`; a role ID of 3 to 64 lowercase
  letters or dashes; a membership keyed by a DID, never the group's). Records
  in those spaces are validated against the bundled lexicons even with
  `validate: false`. Apps may keep their own collections in the meta space.
- **Escalation.** A member assigns only the roles their `canAssign` names,
  can't strip or remove someone holding a role they can't assign
  (`NotAssignable`), and grants no permission they don't hold
  (`ScopeNotHeld`). A policy update grants no more than its maker holds
  (`NotAuthorized`).
- **The last admin.** No write may leave the group without an admin
  (`LastConfigurer`). A batch counts as it lands, so a handover in one
  `applyWrites` is fine.
- **The host's records.** The space index (`org.atgrp.space`) and each
  space's published policy are the host's: writes to them are refused.

`createSpace`, `updateSpace` and `deleteSpace` work as the group under
`org.atgrp.policy` only, naming roles the group has. The meta and members
spaces come with the group: they can't be made or deleted, and the members
space's policy can't be changed.

A group's session can't use `clearRecords`, `importRepo`,
`importSpaceMeta` or the memberspace methods (`putMembers` and the rest):
its records change one checked write at a time, and its spaces have no
member lists of their own. Nor can it reach the AppView unless the app names
it with `atproto-proxy`, as below.

`listSpaces` on a group's session lists only the spaces the token's scope and
the member's roles read now, as vivarium does: an `unlisted` space, or one
whose policy grants none of the member's roles, isn't there for them. A
page can come back shorter than `limit` with a `cursor` for the rest.

### Speaking as the group elsewhere

As the reference host's `proxy.rs`, a token the group signs goes only to a
member whose roles may do anything as it: they hold the whole repo
(`repo:*`; the `admin` role does), and the session's scope holds the method
(`rpc:`, or `transition:generic`). Both are asked at each request, the
scope first (`403 ScopeMissingError`), then the roles (`403 Forbidden` "Only
a member whose roles may do anything as the group (repo:*) may call other
services as it"), ahead of what an `org.atgrp` method's own role grant
would allow.

- `com.atproto.server.getServiceAuth` gives such a member a token with the
  group as `iss`. A token with no `lxm` is allowed, for a minute, as for any
  account. The protected methods are refused as for anyone, and so are the
  space methods (`com.atproto.space.*`, 400 `InvalidRequest`): the host
  itself tells other hosts about the group's spaces. `createAccount` (moving
  the group out) takes `authManageAdmin` too.
- `atproto-proxy` sends a call on as the group to the service it names, with
  a service token for that service. A group's session has no default
  service: a call with no `atproto-proxy` header that would go to the
  AppView is refused (403).

### Group app passwords

An app that can't do OAuth signs in to a group with an app password a member
made for it: `com.atproto.server.createSession` with the group's handle (or
DID) and the password. The password acts for the member who made it:

- **Their roles, at each request.** What the session may do is what the
  member's roles allow as they stand, as for an OAuth session, narrowed by
  the app password's scopes if it has any (an app password with scopes is
  held to them as an account's is). `getServiceAuth` and `atproto-proxy`
  take the whole repo, as above. An app password reads and writes no space,
  with scopes or without: space data is OAuth only.
- **Never full access.** Like a group's OAuth session, it can't manage
  passwords, email, two-factor or the account page.
- **Ended with the membership.** Every request checks that the member is
  still one (`400 ExpiredToken` "Token has been revoked" otherwise), and so
  does every refresh. When a member leaves or is put out, the follow-up
  deletes their app passwords and ends the sessions made with them.
- **Who.** Any member may make one for themselves, on the account page
  (`vlpds.groups.createAppPassword`), with a name of 1 to 64 characters,
  optional scopes and whether it may reach DMs. A group holds 25 at most
  (`TooManyAppPasswords`); names are the group's (`DuplicateName`). A
  member lists and revokes their own; a member whose roles hold
  `authManageAdmin` lists and revokes everyone's.

The group has no password of its own: `createSession` with anything else
than one of its app passwords fails as a wrong password does.

### Apps signed in as the group

The account page lists the apps signed in to a group, over OAuth or with one
of its app passwords, each with the member it acts for and when it signed in
and was last used (`vlpds.groups.listSessions`). A member sees and signs out
their own; a member whose roles hold `authManageAdmin` sees and signs out
everyone's (`revokeSession`). Signing out an app password's session leaves
the app password: revoke the app password to stop it signing in again.

### Follow-up

After any write that changes the group's roles, memberships or spaces, the
host brings the rest into line before it answers:

- a member who may no longer write a group space is taken out of its writer
  set;
- the space index lists exactly the group's spaces that aren't `unlisted`;
- space credentials the host issued to someone who may no longer read the
  space are revoked, here and at each writer's PDS elsewhere (below);
- the OAuth sessions and app passwords of someone no longer a member end;
- each member's list of groups (for the sign-in chooser) is updated.

It is idempotent, and runs for every group hosted on a node when the node
starts, so a crash midway is put right then.

A revoked credential could still read the space's records where they're kept:
each writer's own repo, on their PDS. As the reference host's
`revoke_issued`, the host sends `com.atproto.space.notifyCredentialsRevoked`
(`{space, credentials}`, at most 100 `jti`s a call) to the PDS of each writer
of the space whose account isn't here, signed as the group with the writer's
DID as `aud`. It is sent in the background, once, with a 10 second timeout;
a failure is logged without the space or the writer.

## Joining, leaving and invites

How someone joins depends on the group's `joinPolicy` (its
`org.atgrp.config/self`):

| Policy | `org.atgrp.requestJoin` |
|---|---|
| `open` | admitted at once |
| `approval` (default) | a pending request, which the group answers |
| `invite` | `JoinClosed`, unless the group has invited them |

An invite admits its recipient under any policy. Admitting writes the
person's `org.atgrp.membership` in the members space with the group's
default roles (the `member` role of a new group), as the host, checked like
any membership change. The person's own `org.atgrp.confirmation` is theirs
to write. For an account on this server, this server writes it, wherever
the group is (see [Members here, groups anywhere](#members-here-groups-anywhere)).

People call these methods as themselves, from any PDS:

| Method | What it does | Refusals |
|---|---|---|
| `org.atgrp.requestJoin` (`group`, `invite?`, `message?`) | admits (answering the membership's `uri` and `cid`) or queues a request (answering it); asking again answers the same | `GroupNotFound`, `RepoDeactivated`, `RepoTakendown`, `InvalidInvite`, `JoinClosed` |
| `org.atgrp.cancelJoinRequest` (`group`) | withdraws their pending request | `JoinRequestNotFound` |
| `org.atgrp.leaveGroup` (`group`) | deletes their membership | `NotAMember`; `LastConfigurer` for the group's last admin |

Their PDS reaches this server with `atproto-proxy: <service DID>#atgrp`,
signing a service-auth token for them. The token's audience must be this
server's DID (or `<DID>#atgrp`) and its `lxm` the method. A token without
`lxm` is refused, and each token is accepted once (by its `jti`). From a
session on this server, the same `atproto-proxy` header is served here
directly, as the session's account, when its scopes allow
`rpc:<method>?aud=<service DID>#atgrp`. A header naming another group host
is passed on like any proxied call. Each call counts against the caller's
`space-write-hour` and `space-write-day` limits as a created record does.

### Join requests

A pending request is a private row of the group's (`sJ`, see
[Storage](#storage)), never a record, so only the group reads it. Members
whose roles hold `org.atgrp.authManageMembers` (the `admin` role does)
answer requests, acting as the group:

- `org.atgrp.listJoinRequests` lists them newest first, `limit` (1 to 100,
  default 50) at a time, with a `cursor` for the next page
  (`InvalidCursor` if malformed).
- Approving a request is writing the person's membership. The request is
  deleted when the membership is written.
- `org.atgrp.denyJoinRequest` (`member`) deletes one
  (`JoinRequestNotFound` if there is none).

### Invites

The group invites someone by writing an `org.atgrp.invite` record
(`createdAt`, an optional `expiresAt` in the future, an optional `message`)
in their inbox, the space `at:space/<their DID>/org.atgrp.inbox/self`.
Writing one takes `authManageMembers`. The inbox belongs to the invitee
and lives on their PDS: a memberspace with `publicWrite`, which they make
themselves (here, `com.atproto.space.createSpace` with
`spaceType: org.atgrp.inbox` and `skey: self`). The group's copy of the
invite stays on the group's server, in the group's own repo for that
space, so an invite can be written before the inbox exists.

`requestJoin` with `invite` (the invite's URI) checks that it is one of
this group's unexpired invites in the caller's own inbox (`InvalidInvite`
otherwise). Without `invite`, any such invite admits. Deleting the record
revokes the invite. Once someone joins or is put out, the group's invites
in their inbox are deleted.

## Moderation

Each group is its own moderation service: reports come in, and the group
answers with labels, as the reference host has it. Labels are
`com.atproto.label.record` records the group writes in its own repo, in the
space their subject is in (an account's in the members space), so exactly
those who read a subject read its labels. Deleting one negates it. The
group's `org.atgrp.labeler/self` record in the members space lists the
report reasons, subject types (`account`, `record`) and record collections
it takes; without one, or without a list, it takes them all.

Behind that, the server keeps the group's moderation queue and its
history, private rows of the group's (`sY`, see [Storage](#storage)) that
never leave this server. A *subject* is an account (a DID) or a record in
one of the group's spaces (its `at:space/...` URI). It is `open` or
`resolved`, may carry moderators' tags (`[a-z-]+`, such as `escalated`),
and counts its reports. Its history holds every report, appeal, status
change, note, tag change, label written or deleted, and ejection.

People call these as themselves, from any PDS, as they call the
[joining methods](#joining-leaving-and-invites) (service auth for the
method, or `atproto-proxy: <service DID>#atgrp` from a session here):

| Method | What it does | Refusals |
|---|---|---|
| `org.atgrp.mod.submitReport` (`group`, `subject`, `cid?`, `reasonType`, `reason?`, `rule?`) | files a report: opens the subject, or reopens it, and counts it. `rule` cites one of the group's `org.atgrp.rule` records | `GroupNotFound`; `InvalidSubject` when the subject isn't the group's or is in a space the reporter can't read; `InvalidRequest` for a reason, subject type or collection the labeler doesn't take, or a rule the group doesn't have |
| `org.atgrp.mod.submitAppeal` (`group`, `subject`, `note?`) | appeals a label on the caller's account or record, or the caller's ejection: reopens the subject | `InvalidSubject` (not theirs); `NotAppealable` (no unexpired label, and no ejection) |
| `org.atgrp.mod.querySelfHistory` (`group`, `subject?`, `sort?`, `limit?`, `cursor?`) | the caller's own history: appeals, status changes, labels and ejections on their account and records, without reports, notes, tags or who acted | `InvalidSubject`, `InvalidCursor` |

Appeals and the self history work for former members too.

Members whose roles hold `org.atgrp.authModerate` work the queue, acting as
the group:

- `org.atgrp.mod.querySubjects` lists subjects, `oldest` (default),
  `newest` or latest `updated` first, filtered by `status` and by `tags`
  (any of them).
- `org.atgrp.mod.querySubjectHistory` lists a subject's events, `newest`
  (default) or `oldest` first, naming who acted (`cid`: only those about
  that version of a record).
- `org.atgrp.mod.updateSubject` resolves or reopens a subject, adds a
  note (seen only by moderators), and adds or removes tags. A subject
  nobody reported or appealed is `SubjectNotFound`.

Each pages `limit` (1 to 100, default 50) at a time with a `cursor`
(`InvalidCursor` if malformed); an account the group never had is
`InvalidSubject`. Labeling is writing label records as the group, not one
of these methods, and labeling alone puts nothing in the queue. A
membership a moderator deletes is an *ejection*, which the history keeps
and the ejected person may appeal; leaving the group isn't one.

## Lifecycle

A group has no credentials of its own, so switching it off, deleting it,
its handle and its recovery keys are asked for by a member whose roles hold
`org.atgrp.authManageAdmin` (the founder's `admin` role does), as the
reference group host has them. The roles are read from the group's records
at each call, also while the group is switched off. A member calls these
methods either as themselves (service auth from their own PDS, or a session
here with `atproto-proxy: <service DID>#atgrp`, as for
[joining](#joining-leaving-and-invites)), naming the group in `group`, or
from a group session whose scope holds `rpc:<method>` for `<service
DID>#atgrp`, where `group` may be left out. Anyone else gets `403
Forbidden`, and a DID that isn't a group here gets `GroupNotFound`.

| Method | What it does | Refusals |
|---|---|---|
| `org.atgrp.internal.deactivateGroup` (`group`) | switches the group off | `AlreadyDeactivated`, `RepoTakendown` |
| `org.atgrp.internal.activateGroup` (`group`) | switches it back on, if its DID document still names this server | `NotDeactivated`, `RepoTakendown`, `InvalidRequest` (the DID points elsewhere) |
| `org.atgrp.internal.deleteGroup` (`group`) | deletes it; answers `tombstoned` | `RepoTakendown` |
| `org.atgrp.internal.checkGroupHandle` (`group`, `handle`) | whether the group could take the handle now: `ready`, and `message` when a domain doesn't name the group yet | `HandleNotAvailable`, `InvalidRequest` |
| `org.atgrp.internal.updateGroupHandle` (`group`, `handle`) | gives the group the handle | as `updateHandle`, and `RepoDeactivated` |
| `org.atgrp.internal.listRecoveryKeys` (`group`) | the DID's rotation keys, highest ranked first: whose each is (`steward`, `operator`, `host`), who added a steward's, `hostHolds`, `max` | |
| `org.atgrp.internal.addRecoveryKey` (`group`, `key`) | puts a steward's `did:key` on the DID, ahead of this server's | `InvalidKey`, `AlreadyAdded`, `TooManyKeys`, `NotController` |
| `org.atgrp.internal.removeRecoveryKey` (`group`, `key`) | takes one off | `HostKey`, `UnknownKey`, `NotController` |

**Switched off.** A deactivated group answers `RepoDeactivated`: its repo and
spaces to readers, `requestJoin` to people. Its sessions stop working: each
request is refused with `401 AccountDeactivated`, and a refresh ends the
session. Switched back on, sessions that weren't refreshed meanwhile work
again. A member can't switch on a group the operator took down.

**Deleted.** Deleting a group deletes its account as the operator's
`deleteAccount` does (repo, spaces with their policies, join requests,
moderation queue and history, generation, sessions, private rows) and
drops it from its members' groups index. Records members wrote in its spaces are theirs and stay where they
are. With PLC registration, the DID is tombstoned when its document still
names this server and lists only this server's and the operator's rotation
keys. With a steward's recovery key on it, the DID is left to the stewards.

**Handles.** A handle under this server's domains, or a domain whose
`_atproto` record or `/.well-known/atproto-did` names the group, by the
same rules (and rate limits) as `updateHandle`. A group's session can't
call `com.atproto.identity.updateHandle`: a group never holds `identity:`.

**Recovery keys.** A steward's key ranks ahead of this server's and the
operator's, so for 72 hours its holder can undo whatever this server does to
the group's identity, and can take the group to another host without this
server. PLC takes five rotation keys, so a group has up to five minus the
number of operator keys listed (four when only this server's key is
listed). Only the public `did:key` is sent here. These need a `did:plc`
registered by this server.

**The operator** uses the account methods every account has:
`com.atproto.admin.updateSubjectStatus` (`deactivated`, `takedown`; a taken
down group answers `RepoTakendown`), `com.atproto.admin.deleteAccount`,
`com.atproto.admin.updateAccountHandle`, and `vlpds.admin.ensureRecoveryKey`,
which adds the operator's recovery key to groups too. A group can't ask for
its own deletion: it has no email for `requestAccountDelete`, and a group
session is never full access.

### Moving a group out

A group moves through the standard account migration, as the spec says,
driven by a group session of a member whose roles hold both
`authManageAdmin` and the whole repo (`repo:*`; the `admin` role does), with
the method in the session's scope (`transition:generic` covers them):

1. `com.atproto.server.getServiceAuth` with `lxm`
   `com.atproto.server.createAccount` and the new host's DID as `aud`. An
   app password's session can't: moving out takes OAuth.
2. The new host copies the repo (`com.atproto.sync.getRepo`, its blobs) and
   each group space (`com.atproto.space.exportSpaceMeta` and
   `com.atproto.space.getRepo`, read as the group).
3. `com.atproto.identity.requestPlcOperationSignature` answers without
   sending anything, and `signPlcOperation` signs without a token: a group
   has no email.
4. Once the new host has sent the operation, `deactivateGroup` here. The
   group can't be switched back on here while its DID names another host,
   and `deleteGroup` then deletes the copy without ending the DID.

Join requests, sessions and moderation state stay here, as the spec says
private host state does. The new host must implement `org.atgrp.policy`.

## The account page

With `--groups`, the account page (`/account`) has a **Groups** screen for
the account it's working as (the signed-in account, or one of its
[characters](controlled-accounts.md)):

- **Your groups.** The groups the account belongs to, with its roles in
  each: those hosted here, and those hosted elsewhere that it holds a
  confirmation for or asked to join. A group elsewhere shows where the
  account stands (*Asked to join*, *No longer a member*, or that its
  server can't be reached).
- **Invites.** Invites from groups here and from groups elsewhere (read
  from the account's inbox), each with **Accept** (`requestJoin` with the
  invite), **Ignore** (hides that invite here) and **Block** (no more
  invites from the group), and the blocked groups with **Unblock**. If the
  account has no inbox yet, the screen offers to make one (the
  `org.atgrp.inbox/self` memberspace with `publicWrite`, as above): groups
  here can invite without it, groups elsewhere can't. The sign-up form
  offers it too (*Receive group invites*).
- **Find a group** by handle or DID, and **New group**: a handle, display
  name, description, join policy, and whether the group is public. The
  account is its founder and first admin, as with `prompt=create`, and the
  form is rate-limited as sign-ups are.
- **A group's page.** Someone outside the group can join it, ask to, accept
  an invite or withdraw a request. A member sees their roles, the members
  and the roles, and can leave. A member also sees what the group's
  moderators decided about them, and can appeal it. A group hosted elsewhere
  has a page too, with only these: it is run at its own server. What else shows depends on what their roles
  hold: changing members' roles and removing members, answering join
  requests, inviting by handle or DID and revoking invites, join links and
  invites by email, email notices, the moderation queue and downloading its
  history, creating,
  editing and deleting roles (display name, description, permissions picked
  from the `org.atgrp.*` permission sets, which roles it can assign, and
  whether new members get it), and editing the group's name, description
  and join policy.
- **Apps signed in as the group** and **Group app passwords**, on every
  member's page: the apps signed in to the group for them (or for anyone,
  for a member who manages the group), with a sign-out button each; the
  group's app passwords the same way; and a form to make an app password,
  which shows the password once.

People are shown by handle: an account here by its own, an account on another
server by the handle its DID document claims, once that handle resolves back
to the same DID (atproto's two-way check; looked up a few at a time, kept ten
minutes). Without a verified handle, the page shows the DID.

The page is a session of the member, never of the group. Each change is
made by the server as that member, through the same checks as a group
session's writes: their roles as they stand at the write, the escalation
and last-admin rules, and the follow-up. A refusal shows the server's
error, such as `NotAssignable` or `LastConfigurer`.

The page's methods (`vlpds.groups.*`) take the account's own full session.
App passwords and OAuth tokens from other apps can't use them.

| Method | What it does |
|---|---|
| `listMyGroups` | the account's groups, with its roles and whether it can manage each; one hosted elsewhere has `remote`, `host` and `status` (`member`, `pending`, `former`, or `unknown` with `unreachable`) |
| `createGroup` (`handle`, `displayName?`, `description?`, `joinPolicy?`, `publicRead?`) | makes a group with the account as founder |
| `getGroup` (`group`) | the group as the account may see it: its name and config if it's public or the account is a member, has asked to join or is invited; its roles and members if the account's roles read the members space; what the account's roles let it change |
| `putMember`, `removeMember` (`group`, `member`, `roles?`) | writes or deletes a membership. Without `roles`, a new member gets the default roles, which approves a join request |
| `putRole`, `deleteRole` (`group`, `id`, ...) | writes or deletes an `org.atgrp.role` |
| `updateGroup` (`group`, `displayName?`, `description?`, `joinPolicy?`) | the group's `org.atgrp.about` (its other fields kept) and `org.atgrp.config`, in one batch |
| `listJoinRequests`, `denyJoinRequest` | `org.atgrp.listJoinRequests` and `denyJoinRequest` as the member |
| `listInvites`, `invite` (`invitee`: handle or DID), `revokeInvite` (`uri`) | the group's invites |
| `join`, `cancelJoinRequest`, `leave` (`group`) | `requestJoin`, `cancelJoinRequest` and `leaveGroup` for the account, at the group's host wherever it is, with the account's confirmation kept in step |
| `listMyInvites`, `createInbox` | the account's inbox, the invites in it from groups here and elsewhere, and the groups it `blocked` |
| `getRemoteGroup`, `ignoreInvite`, `blockGroup`, `unblockGroup`, `querySelfHistory`, `submitAppeal` | the account as a member of groups anywhere: [below](#members-here-groups-anywhere) |
| `querySubjects` (`group`, `status?`, `tag?`, `sort?`, `limit?`, `cursor?`), `querySubjectHistory` (`group`, `subject`), `updateSubject` (`group`, `subject`, `cid?`, `status?`, `note?`, `addTags?`, `removeTags?`) | the group's moderation queue as the member: `org.atgrp.mod.querySubjects` and the rest, held to their roles (`authModerate`), each subject and actor with its handle |
| `listSessions` (`group`), `revokeSession` (`group`, `id`) | the apps signed in to the group: the account's own, or everyone's for a member holding `authManageAdmin` (`all: true`). Each has `id`, `kind` (`oauth` or `appPassword`), `member`, `handle`, `clientId` and `scope` or `appPassword`, `signedInAt`, `refreshedAt` and `expiresAt`. A session that isn't the caller's to end is `403 Forbidden`, a missing one `400 NotFound` |
| `createAppPassword` (`group`, `name`, `privileged?`, `scopes?`), `listAppPasswords` (`group`), `revokeAppPassword` (`group`, `name`) | the group's app passwords, as above. `createAppPassword` answers with the password, once; the listing has `name`, `member`, `handle`, `createdAt`, `privileged` and `scopes` |
| `createJoinLink`, `listJoinLinks`, `revokeJoinLink`, `joinByLink`, `inviteByEmail` | [join links](#join-links) and [invites by email](#invites-by-email) |
| `setNotices` | turns the account's [email notices](#email-notices) for the group on or off |
| `exportModeration` | the group's [moderation history](#exporting-the-moderation-history) as JSON lines |

Writes count against the member's `space-write-hour` and `space-write-day`
limits. On a cluster, a method naming a `group` runs on the node holding
the group's shard; the person methods and the member-side ones run on the
node holding the account's. The two listings read groups only on the node holding
the account's shard, as the sign-in chooser does.

The server notes each invite a group here writes, from this page or from a
group's own session (`_invites:{invitee}`, see [Storage](#storage)), so the
invitee's page can find it. The page also reads the writer set of the
invitee's inbox, when the inbox is on this server.

## Join links

A member whose roles may invite (those that may write an `org.atgrp.invite`;
`authManageMembers` does) can make a *join link* on the group's page.
Whoever opens it and signs in here joins the group, whatever its
`joinPolicy`, as an invite admits its recipient. Someone whose account is
on another server can use one too, by signing in at their own server from
the link's page (see [The join page](#the-join-page)). Neither the spec nor
the reference group host has join links: they are this server's own.

A link may have an expiry, a number of people it lets in (1 to 10,000, or
any number), and roles it gives on top of the group's default roles, each
one its maker may assign (`NotAssignable` otherwise). Its code (16 letters
and digits in groups of four, 80 bits) is shown once, when it's made: the
server keeps only a keyed hash of it. The group's page lists the links by
the code's last four letters, with their uses, maker and state, and any
member who may invite can revoke one.

A link stops working when it expires, has let in as many people as it may,
is revoked, or its maker may no longer make it: they left, or lost the role
that let them invite or assign its roles. Someone already in the group who
opens one stays as they are and spends no use.

| Method | What it does | Refusals |
|---|---|---|
| `createJoinLink` (`group`, `expiresAt?`, `maxUses?`, `roles?`) | a new link: its `code`, the join page's `url`, and the link as `listJoinLinks` shows it | `Forbidden`, `NotAssignable`, `InvalidRequest` (an expiry in the past, `maxUses` out of range, a role the group doesn't have, 200 links already) |
| `listJoinLinks` (`group`) | the group's links, newest first: `id`, `createdBy`, `createdAt`, `expiresAt`, `maxUses`, `uses`, `roles`, `email`, `hint`, `state` (`live`, `expired`, `usedUp`) | `Forbidden` |
| `revokeJoinLink` (`group`, `id`) | deletes one | `Forbidden`, `JoinLinkNotFound` |
| `getJoinLink` (`group`, `code`), no session | what the join page shows: the group's DID and handle; its name, description and join policy when the link works or the group is public (or the visitor is in it); `state` (`live`, `expired`, `usedUp`, `notFound`); a live link's expiry, roles and whether it's for one person. With a visitor session, `viewer`: `did`, `handle`, `member`, `confirmed` (the group has heard of their confirmation) and the `csrf` token its `joinByLink` sends | `GroupNotFound` |
| `joinByLink` (`group`, `code`) | joins the signed-in account, or a visitor session's DID, answering as `requestJoin` does | `JoinLinkNotFound`, `JoinLinkExpired`, `JoinLinkUsedUp`, and `requestJoin`'s own |

These are account page methods (`vlpds.groups.*`, the account's own full
session) except `getJoinLink`, and `joinByLink` with a visitor session.
Making, revoking and joining count against the member's (or visitor's DID's)
`space-write-hour` and `space-write-day` limits.

### The join page

A link is `https://<this server>/groups/join/<group DID>/<code>`. The page
shows the group's name and description (a private group's only while the
link works) and what the link does. Signed in, joining is one click.
Signed out, the page asks one thing, the visitor's handle, and goes by the
answer: an account on another server signs in there (below), an account
here signs in here, and a handle nobody can find is told so. Making an
account here is a small link underneath, for someone with none anywhere,
never the way in for someone who has one elsewhere.

**Joining from another server.** The page checks the handle names an
account elsewhere (`/oauth/owner/where`), and
`/oauth/owner/start?purpose=join&group=…&code=…` takes it from there. That
needs `--groups` only, not `--controlled-accounts`.

1. The server checks the link works now (a dead one goes back to the page
   with its refusal), resolves the handle to a DID, the DID to its PDS and
   that PDS to its authorization server, and pushes a request there (PAR,
   PKCE, DPoP, `login_hint`) as this server's client for that group,
   `/oauth/owner/groups/<group DID>/client-metadata.json`. It asks for
   `atproto` and
   `space:org.atgrp.members?authority=<group DID>&skey=self&collection=org.atgrp.confirmation&action=create&action=update`,
   which that document declares word for word: one group's members space,
   one collection, nothing to read. If the server refuses the request (a
   server without space scopes may refuse the scope, or the document
   declaring it), it asks again as `/oauth/owner/basic/client-metadata.json`
   for `atproto` alone.
2. The person signs in at their own server and allows it. The callback
   takes only the browser that started it (the device cookie), once, and
   checks the token's `sub` is the DID it started with.
3. It redeems the link for that DID, as `joinByLink` does for an account
   here: the link's expiry, uses, roles and its maker's right to invite are
   checked again, the join policy ignored, and someone already in spends no
   use.
4. Then, with their token, it writes their `org.atgrp.confirmation/self` in
   the group's members space at their server (`com.atproto.space.putRecord`,
   the space as `at:space/…`, then once more in the older
   `at://…/space/…` form if their server calls that URI invalid). Their
   server tells this one, as it tells any space's authority.
5. Then it revokes the token. Nothing of the other server's is kept.

If the confirmation can't be written (the space scope wasn't granted, their
server has no Spaces, or it can't be reached), they are in all the same,
unconfirmed, and the page says so: the group's member list marks them
*unconfirmed*, and apps may leave them out of the roster until they write
it from an app of their own. Errors from their server come back to the page
as a plain message: unreachable, refused the sign-in, cancelled, or failed.

**The visitor session.** The browser comes back with a `vlpds-visit` cookie
(`HttpOnly`, `SameSite=Strict`, `Path=/xrpc`) naming the DID and its handle,
MAC'd by the server, bound to the browser's device cookie and good for ten
minutes. It isn't a sign-in: only `getJoinLink` (which then answers
`viewer`) and `joinByLink` read it, and `joinByLink` takes it only from this
server's own page (`Sec-Fetch-Site: same-origin`) with the CSRF token
`viewer.csrf` derived from the cookie. Every other endpoint ignores the
cookie, so it gets what a signed-out caller gets. A `joinByLink` with it has
no token of the person's server, so it can't write a confirmation: the page
sends someone who isn't in yet through the sign-in again instead.

**Leaving.** `/groups/leave/<group DID>` signs a member whose account is
elsewhere in the same way (`purpose=leave`; the scope is the same with
`action=delete`). The callback runs `leaveGroup` for that DID, then deletes
their confirmation at their server where the token allows, then revokes the
token.

## Invites by email

With a mailer configured (`--email-smtp-url` or `--email-api-url`, see
[Email](email-and-moderation.md#email)), a member who may invite can enter
an email address on the group's page (`vlpds.groups.inviteByEmail`:
`group`, `email`, `message?`, `expiresAt?`).
The server mails it a link for one person, working for a week unless the
inviter says otherwise, with the inviter's handle and message. Whoever
redeems the link while signed in joins, as with any link, and the group's
page lists it with the address it went to.

Nothing looks the address up. The answer, the mail and the limits are the
same whether or not it belongs to an account here, and the mail isn't
filed under any account. Each invite spends the inviter's
`group-invite-mail` (20 a day) and then the [mail
budgets](email-and-moderation.md#mail-budgets), with the recipient counted
as `mailto:{address}` as a sign-up code's is. Without a mailer the method
answers `InvalidRequest`, and the page doesn't offer it. A malformed
address is `InvalidEmail`.

## Email notices

With a mailer configured, the server mails a group's members when there's
something for them to answer:

- a new request to join, to those whose roles answer requests
  (`listJoinRequests`; `authManageMembers` holds it). Asking again isn't a
  new request.
- a new report, to those whose roles work the moderation queue
  (`mod.querySubjects`; `authModerate` holds it). It doesn't name the
  reporter.

Only members hosted here, active, with a confirmed email, are mailed, and
each gets at most one mail an hour per group and kind: what comes in
during the hour waits on the group's page. Each mail spends the [mail
budgets](email-and-moderation.md#mail-budgets) like any account mail, and a
spent budget drops it.

A member turns either kind off for a group on the group's page
(`vlpds.groups.setNotices`: `group`, `joinRequests?`, `reports?`), or with
the link in the mail, which opens `/groups/notices` and needs no sign-in
(`vlpds.groups.turnOffNotices`: `group`, `member`, `kind`, and the server's
signature, `InvalidToken` otherwise). `getGroup` answers `notices`, the
kinds the member's roles would get and whether each is on.

## Exporting the moderation history

A member whose roles may query the moderation queue (`authModerate`) can
download the group's whole moderation history from its page
(`vlpds.groups.exportModeration`, `group`): one `org.atgrp.mod.defs#eventView`
per line, oldest first, naming who acted, as `application/jsonl`. The spec
leaves an export to the host, and the reference group host has none. Anyone
else gets `403 Forbidden`.

## Members here, groups anywhere

An account on this server can be a member of a group on any group host, as
it can of one here. The account page, and apps signed in to the account,
reach a group the same way whatever its host.

**Finding a group's host.** A group here is served in process. For any other
group, the server reads the group's DID document. It uses the document's
`#atgrp` service if it lists one. Otherwise it asks the group's
`#atproto_pds` (`describeServer`) for its service DID, and checks that this
DID's own document lists `#atgrp` at the same origin. The answer is cached
for ten minutes. A group with no host that answers is `GroupNotFound`.

**Proxying.** An app signed in to an account here can send
`atproto-proxy: <group DID>#atgrp` with any `org.atgrp.*` method. The server
finds the group's host as above and passes the call on with the account's
service auth, as for any proxied call. The token's `aud` is the host's
service DID, its `lxm` the method, and its `jti` is fresh each time. The
account page's person methods sign the same way, with `aud`
`<host DID>#atgrp`. A group host claims each `jti` once, so no token is
reused.

**Confirmations.** `org.atgrp.confirmation/self` is the member's record in
their repo for the group's members space. This server writes it for an
account here once the account is admitted: on `join` when admitted at once,
on `joinByLink`, and for the founder of a group made here (by `prompt=create`,
the account page or the operator). For a pending request, it is written once
the request turns out to be answered: the next time `listMyGroups` or the
group's page reads the group. The server deletes it when the account leaves
(also when the host says `NotAMember`, as for someone put out). The account's
PDS tells the group's host as it tells any space authority. A pending request
to a group elsewhere is noted on the account (`grpjoin/`, see
[Storage](#storage)) until it is answered or withdrawn.

**Reading a group elsewhere.** `getRemoteGroup` (`group`) shows a group
hosted elsewhere as the account sees it: its name, description and join
policy when the account may read its meta space, the account's roles when
it is a member, its pending request, and the invites from it. The server
reads these the way a syncer does. It mints a delegation token here and asks
the group's host for a space credential (`authorizeSpaceSync`) bound to a
key made for it. It then reads with signed `getRecord` calls, checking each
record's MAC against the group's KEM key. Nothing on that page manages the
group; that happens in an app signed in to the group at its own server.

**Invites from elsewhere.** A group elsewhere writes its invite in its own
repo for the account's inbox, and tells this server (`notifyRepoUpdate`),
which adds the group to the inbox's writers. `listMyInvites` reads the
invites from each such group's host, using a credential the account (the
inbox's authority) issues itself. It leaves out groups the account is
already in, invites it ignored, and expired ones, and lists each group's 3
newest at most.

**Ignoring and blocking.** These are the account's own controls; the spec
names neither.

| Method | What it does |
|---|---|
| `ignoreInvite` (`uri`) | hides one invite in the account's inbox from its page (the newest 50 per group are remembered). The record is the group's and stays; a newer invite from the group shows |
| `blockGroup` (`group`) | removes the group from the inbox's writers and refuses its writes from then on, so its invites there go away and it can't write again. It also drops the hint of invites from a group here |
| `unblockGroup` (`group`) | lets it invite again |

The inbox also takes at most 200 groups as writers: a write from a new group
past that is refused (`403`), as is one from a blocked group. Both refusals
come from `notifyRepoUpdate`, so the group's host drops the notice rather
than retrying it.

**Moderation about you.** `querySelfHistory` (`group`, `limit?`, `cursor?`)
and `submitAppeal` (`group`, `subject`, `note?`) are
`org.atgrp.mod.querySelfHistory` and `submitAppeal` for the account, at the
group's host wherever it is. The history shows what the group's moderators
decided about the account and its records: status changes, labels and
ejections, without reports, notes or who acted. The group's page lists the
history and offers **Appeal** on each subject decided on.

The member-side methods run on the node holding the account's shard, as do
`join`, `cancelJoinRequest` and `leave`.

## Storage

Outside Spaces' own rows:

- `_groups:{member}` / `g:{group}` (private): the groups a member belongs
  to, kept by the follow-up and checked against the group's records whenever
  it is read.
- `grpcred/{expiry}/{jti}` (private, on the group): the space credentials
  issued for the group's spaces, so the follow-up can revoke those whose
  holder lost access.
- `sJ/{group}\0r{member}` and `sJ/{group}\0q{order}`: the group's pending
  join requests and their order, newest first.
- `sY/{group}\0...`: the group's moderation queue and history. Each
  subject (`s`) with its place in the queue's three orders (`c`, `n`,
  `u`), and each event (`e`) indexed by its subject (`h`) and by the
  account it concerns (`o`). Deleting the group deletes them.
- `grpkey/{did:key}` (private, on the group): who added each recovery key,
  and when.
- `_invites:{invitee}` / `g:{group}` (private): a hint that a group here
  wrote an invite in someone's inbox, for their account page. It is
  checked against the group's records whenever it is read, and dropped once
  none of its invites is live.
- `grplink/{digest}` (private, on the group): the group's join links
  (`id`, maker, expiry, uses, roles, the address an invite by email went
  to). `digest` is a keyed hash of the code; the code isn't stored.
- `oauth:owner:{state}` / `oauth/owner` (private): a sign-in at another
  server in progress, for a join link or leaving (as for an owner's
  sign-in), with its purpose, the group, and the link's code sealed with a
  key the state names. The callback deletes it; it's good for ten minutes.
  The visitor session afterwards is a cookie only; nothing is stored.
- `grpnotice/{member}` (private, on the group): the notices a member turned
  off for the group, and when each kind was last mailed to them.
- `grpjoin/{group}`, `grpblock/{group}` and `grpignore/{group}` (private,
  on the member): a pending request to a group elsewhere (`createdAt`,
  `message`), a blocked group (`at`), and the invites the member ignored
  from a group (`uris`, at most 50). Deleting the account deletes them.
- OAuth sessions and remembered consent for a group carry the member.
- A group's app passwords are an account's app password rows (`apppass/`,
  `apphash/`, private, on the group) with a `member`, and the sessions made
  with them (`sess/`) carry it too. They go with the group, as an account's
  do.

And `sV/{group}\0`, the group's *generation*. It counts changes to the group's roles, memberships and spaces.
A write checked against a group's roles carries the generation it was checked
at, and the repo worker refuses it if the generation has moved since. The
handler then checks again on the new state, so no write slips through on
roles that were just taken away.

A build without groups reads a group's spaces as closed to everyone but the
group (their rows carry the closest older form, a member list with no
members).

## Interop

Tested against the reference group host (`bluesky-social/group-host`
0.8.0, with its `atgrp` CLI and the reference PDS on the spaces alpha) and
vivarium 0.0.11, both ways round: accounts here in their groups, and their
accounts in groups here. Joining, approval, confirmations, invites into an
inbox on either side, reading a group's spaces with a delegation and
`authorizeSpaceSync`, a removed member's credentials revoked at the
member's server, reports, appeals and the self history all work.

Known differences:

- A group's own DID document, on both, names only `#atproto_pds`. This
  server finds the group host through that host's `describeServer` DID
  (see [Members here, groups anywhere](#members-here-groups-anywhere)).
- `listJoinRequests`, `denyJoinRequest` and the moderators' `mod.*`
  methods take a group session here, as the spec and vivarium have them.
  The reference also takes a member's service auth, and its `atgrp` CLI
  uses that, so `atgrp join` and `atgrp mod` don't work against this
  server. Commands that write as the group go through the reference's own
  `org.atgrp.internal.getGroupAuth`, which this server doesn't have.
  `atgrp group handle` and `atgrp group deactivate` work.
- Neither can take a group moving out of this server. The reference moves
  groups only between its own hosts (`org.atgrp.internal.migrate*`), and
  vivarium's `createAccount` takes no existing DID.
- The reference's group sign-in sends a member to their own server from a
  console that must be `https` at a public name. That wasn't tried against
  this server. vivarium lets a member pick who they are without signing in.
- The reference keeps a labeler listing the six `org.atgrp.mod.defs`
  reasons and refuses other report reasons. A group here without a labeler
  takes any reason.
- When a member here leaves, the group's host refuses the notice that their
  confirmation was deleted, since they no longer write in the members
  space. Both hosts have dropped the member's records there by then.
- DID documents that give keys in the legacy 2019 form (the reference's
  test PLC does) are read as Multikey.

## What's not here yet

- Moving a group in. `importSpaceMeta` refuses an `org.atgrp.policy`
  space with `UnsupportedPolicy` (as a server without `--groups` does),
  and an account arriving by `createAccount` doesn't become a group: its
  migration session would be a group session with no member. A group can
  move out of this server, not into it yet.
- Managing a group hosted elsewhere from this account page. Its page here
  only joins, leaves, and shows and appeals its moderators' decisions about
  the account; the rest takes an app signed in to the group at its host.
- An invite from a group elsewhere written before the account's inbox
  exists is lost: this server refuses the group's notice (there is no
  space to write in), and the group's host drops it. The group has to
  invite again once the inbox is there.
- A confirmation for a request answered while nobody is looking: the
  server writes it the next time the account's groups or the group's page
  is read, not when the group answers (no host tells the member's PDS).
- On a cluster, a confirmation for a group made here, or joined by link,
  is written only when the founder or member is on the node holding the
  group's shard. The account page's listings read groups here only on the
  account's node.
- Confirming later. A member who joined from another server unconfirmed
  (their server refused the space scope or has no Spaces) has to write
  their `org.atgrp.confirmation` from an app of their own; signing in with
  the link again tries once more, and nothing else here retries it.
- A visitor session can't leave. Leaving from another server is the leave
  page's own sign-in, so the confirmation can be deleted with a token.
- On a cluster, the callback of a sign-in from another server redeems the
  link on whichever node the browser lands on. That has been tried on a
  single node only.
- Notices to members hosted elsewhere, and digests: a member here gets at
  most one mail an hour per group and kind, and nothing collects what
  came in meanwhile.
- On a cluster, the sign-in chooser and consent read a group's records only
  on the node holding its shard: a member signing in through another node
  doesn't see the group yet.
- An activity list of what each app did as the group (the reference host
  logs its group tokens' calls). The sign-in log has the sign-ins: an OAuth
  sign-in on the member's account, an app password's on the group's.
- The reference host's own names for the same things
  (`org.atgrp.internal.createAppPassword`, `listAppPasswords`,
  `revokeAppPassword`, `listGroupTokens`, `revokeGroupToken`): here they are
  the account page's `vlpds.groups.*` methods, on the member's full session.
  The reference lets only a member who may do anything as the group make an
  app password; here any member may, bounded by their roles.
- An MCP endpoint for groups: vlpds has no MCP endpoint.
